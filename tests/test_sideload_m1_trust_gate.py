"""Tests for M1 sideload scope, offline APK v2/v3 verification, and trust gate."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import struct
import time
import zipfile
import zlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

from fxapk.core import apk_sig_verify as _asv
from fxapk.core import pipeline
from fxapk.core.apk_sig_verify import (
    _APK_SIG_BLOCK_MAGIC,
    _APK_SIG_V2_BLOCK_ID,
    _APK_SIG_V3_BLOCK_ID,
    _APK_SIG_V31_BLOCK_ID,
    _PROOF_OF_ROTATION_ATTR_ID,
    _ROTATION_MIN_SDK_VERSION_ATTR_ID,
    _STRIPPING_PROTECTION_ATTR_ID,
    ApkSignatureVerification,
    verify_apk_v2_v3_signature,
)
from fxapk.core.models import AnalysisConfig
from fxapk.core.sideload_trust import (
    INSTALL_SOURCE_RECEIPT_SCHEMA,
    MODEL_SCOPE_POLICY,
    TRUSTED_BASELINE_SCHEMA,
    InstallSourceReceiptError,
    TrustedSignerBaselineError,
    evaluate_sideload_trust,
    load_trusted_signer_baseline,
    parse_install_source_receipt,
    seal_trusted_signer_baseline,
)
from tests.conftest import FakeContext


def _make_key_and_cert(
    *,
    kind: str = "rsa",
    common_name: str = "Synthetic Vendor Release",
) -> tuple[Any, bytes, str]:
    if kind == "rsa":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        private_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Synthetic Org"),
        ]
    )
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .sign(private_key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return private_key, der, hashlib.sha256(der).hexdigest()


def _lp(data: bytes) -> bytes:
    return struct.pack("<I", len(data)) + data


def _merkle_sha256(sections: list[bytes]) -> bytes:
    chunk_digests: list[bytes] = []
    for sec in sections:
        pos = 0
        while pos < len(sec):
            chunk = sec[pos : pos + 1024 * 1024]
            chunk_digests.append(
                hashlib.sha256(b"\xa5" + struct.pack("<I", len(chunk)) + chunk).digest()
            )
            pos += 1024 * 1024
    return hashlib.sha256(
        b"\x5a" + struct.pack("<I", len(chunk_digests)) + b"".join(chunk_digests)
    ).digest()


def _build_unsigned_zip(
    package_name: str = "com.example.oa.portal",
    extra_entries: dict[str, bytes] | None = None,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        manifest = (
            f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            f'package="{package_name}"><application/></manifest>'
        ).encode("utf-8")
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"synthetic-dex-body" * 8)
        for name, payload in (extra_entries or {}).items():
            zf.writestr(name, payload)
    return buf.getvalue()


def _sign_zip_v2_v3(
    unsigned_zip: bytes,
    private_key: Any,
    cert_der: bytes,
    *,
    include_v2: bool = True,
    include_v3: bool = False,
    v2_strip_attr_v3: bool = False,
    v2_apksigner_zero_tail: bool = False,
    v3_max_sdk: int = 0x7FFFFFFF,
    v3_rotation_min_sdk_attr: bool = False,
    include_v31_block: bool = False,
    extra_digest_algo: int | None = None,
    override_cert_der: bytes | None = None,
    algo_id: int = 0x0101,
) -> bytes:
    eocd_pos = unsigned_zip.rfind(b"PK\x05\x06")
    assert eocd_pos > 0
    _d1, _d2, _e1, _e2, _cd_size, cd_offset = struct.unpack_from("<HHHHII", unsigned_zip, eocd_pos + 4)
    sec1 = unsigned_zip[:cd_offset]
    sec2 = unsigned_zip[cd_offset:eocd_pos]
    eocd = bytearray(unsigned_zip[eocd_pos:])

    # Patched EOCD holds sig_block_offset == cd_offset (before inserting signing block).
    patched_eocd = bytes(eocd)
    content_digest = _merkle_sha256([sec1, sec2, patched_eocd])

    pub_spki = private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    embedded_cert = override_cert_der if override_cert_der is not None else cert_der

    def _sign_bytes(data: bytes) -> bytes:
        if algo_id == 0x0101:
            return private_key.sign(
                data,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        if algo_id == 0x0201:
            return private_key.sign(data, ec.ECDSA(hashes.SHA256()))
        raise ValueError("unsupported test algo")

    def _make_scheme_block(*, is_v3: bool) -> bytes:
        digest_items = _lp(struct.pack("<I", algo_id) + _lp(content_digest))
        if extra_digest_algo is not None:
            digest_items += _lp(struct.pack("<I", extra_digest_algo) + _lp(content_digest))
        digests = _lp(digest_items)
        certs = _lp(_lp(embedded_cert))
        attrs_blob = b""
        if not is_v3 and v2_strip_attr_v3:
            attrs_blob = _lp(struct.pack("<II", _STRIPPING_PROTECTION_ATTR_ID, 3))
        if is_v3 and v3_rotation_min_sdk_attr:
            attrs_blob = _lp(struct.pack("<II", _ROTATION_MIN_SDK_VERSION_ATTR_ID, 33))
        attrs = _lp(attrs_blob)
        if is_v3:
            signed_data = digests + certs + struct.pack("<II", 28, v3_max_sdk) + attrs
        else:
            signed_data = digests + certs + attrs + (b"\x00\x00\x00\x00" if v2_apksigner_zero_tail else b"")
        sig = _sign_bytes(signed_data)
        sigs = _lp(_lp(struct.pack("<I", algo_id) + _lp(sig)))
        if is_v3:
            signer = (
                _lp(signed_data)
                + struct.pack("<II", 28, v3_max_sdk)
                + sigs
                + _lp(pub_spki)
            )
        else:
            signer = _lp(signed_data) + sigs + _lp(pub_spki)
        return _lp(_lp(signer))

    pairs = bytearray()
    if include_v2:
        v2_block = _make_scheme_block(is_v3=False)
        pairs += struct.pack("<QI", 4 + len(v2_block), _APK_SIG_V2_BLOCK_ID) + v2_block
    if include_v3:
        v3_block = _make_scheme_block(is_v3=True)
        pairs += struct.pack("<QI", 4 + len(v3_block), _APK_SIG_V3_BLOCK_ID) + v3_block
    if include_v31_block:
        pairs += struct.pack("<QI", 8, _APK_SIG_V31_BLOCK_ID) + b"\x00\x00\x00\x00"

    block_size = len(pairs) + 24
    signing_block = (
        struct.pack("<Q", block_size)
        + bytes(pairs)
        + struct.pack("<Q", block_size)
        + _APK_SIG_BLOCK_MAGIC
    )
    new_cd_offset = cd_offset + len(signing_block)
    struct.pack_into("<I", eocd, 16, new_cd_offset)
    return sec1 + signing_block + sec2 + bytes(eocd)


def _pinned_baseline(vendor_pkg: str, cert_sha256: str) -> bytes:
    return seal_trusted_signer_baseline(
        {
            "schema_version": TRUSTED_BASELINE_SCHEMA,
            "model_scope": MODEL_SCOPE_POLICY,
            "entries": [
                {
                    "vendor_id": "synthetic_oa_vendor",
                    "display_name": "Synthetic OA Vendor",
                    "package_names": [vendor_pkg],
                    "package_prefixes": [],
                    "trusted_cert_sha256s": [cert_sha256],
                    "verification_status": "verified_signer_pin",
                }
            ],
        }
    )


def test_valid_v2_and_v3_signatures_grant_pinned_exemption(tmp_path: Path) -> None:
    key, cert_der, cert_sha = _make_key_and_cert(kind="rsa")
    unsigned = _build_unsigned_zip("com.example.oa.portal")
    signed_v2_v3 = _sign_zip_v2_v3(
        unsigned, key, cert_der, include_v2=True, include_v3=True, v2_strip_attr_v3=True
    )
    apk_path = tmp_path / "vendor_v2_v3.apk"
    apk_path.write_bytes(signed_v2_v3)

    ver = verify_apk_v2_v3_signature(apk_path)
    assert ver.verified is True
    assert ver.verified_schemes == ("v2", "v3")
    assert ver.signer_cert_sha256 == cert_sha
    assert ver.signed_package_name == "com.example.oa.portal"
    assert ver.sample_sha256 == hashlib.sha256(signed_v2_v3).hexdigest()

    baseline = load_trusted_signer_baseline(_pinned_baseline("com.example.oa.portal", cert_sha))
    report = {
        "package_name": "com.example.oa.portal",
        "meta": {"package_name": "com.example.oa.portal", "sample_sha256": ver.sample_sha256},
        "findings": [],
    }
    decision = evaluate_sideload_trust(apk_report=report, apk_path=apk_path, baseline=baseline)
    assert decision.exempt is True
    assert decision.exemption_basis == "verified_apk_signer_baseline"
    assert decision.signature_verified is True
    assert decision.impersonation_cert_mismatch is False


def test_ecdsa_v2_signature_and_one_byte_tamper_rejected(tmp_path: Path) -> None:
    key, cert_der, cert_sha = _make_key_and_cert(kind="ecdsa")
    unsigned = _build_unsigned_zip("com.example.oa.ec")
    signed = _sign_zip_v2_v3(unsigned, key, cert_der, include_v2=True, algo_id=0x0201)
    good_apk = tmp_path / "ec_good.apk"
    good_apk.write_bytes(signed)
    assert verify_apk_v2_v3_signature(good_apk).signer_cert_sha256 == cert_sha

    tampered = bytearray(signed)
    tampered[40] ^= 0x01
    bad_apk = tmp_path / "ec_tampered.apk"
    bad_apk.write_bytes(bytes(tampered))
    ver = verify_apk_v2_v3_signature(bad_apk)
    assert ver.verified is False
    assert ver.reason_code == "content_digest_mismatch"

    baseline = load_trusted_signer_baseline(_pinned_baseline("com.example.oa.ec", cert_sha))
    decision = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.example.oa.ec",
            "meta": {"sample_sha256": hashlib.sha256(bytes(tampered)).hexdigest()},
            "findings": [],
        },
        apk_path=bad_apk,
        baseline=baseline,
    )
    assert decision.exempt is False
    assert decision.impersonation_cert_mismatch is True


def test_cert_stuffing_attack_blocked_and_flags_impersonation(tmp_path: Path) -> None:
    _victim_key, victim_cert_der, victim_cert_sha = _make_key_and_cert(kind="rsa")
    attacker_key, _attacker_cert_der, _attacker_sha = _make_key_and_cert(kind="rsa")
    unsigned = _build_unsigned_zip("com.example.oa.portal")
    forged = _sign_zip_v2_v3(
        unsigned,
        attacker_key,
        victim_cert_der,
        include_v2=True,
        override_cert_der=victim_cert_der,
    )
    apk_path = tmp_path / "cert_stuffed.apk"
    apk_path.write_bytes(forged)

    ver = verify_apk_v2_v3_signature(apk_path)
    assert ver.verified is False
    assert ver.reason_code == "public_key_mismatch"

    baseline = load_trusted_signer_baseline(_pinned_baseline("com.example.oa.portal", victim_cert_sha))
    decision = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.example.oa.portal",
            "meta": {
                "sign_sha256": victim_cert_sha,
                "sample_sha256": hashlib.sha256(forged).hexdigest(),
            },
            "findings": [],
        },
        apk_path=apk_path,
        baseline=baseline,
    )
    assert decision.exempt is False
    assert decision.impersonation_cert_mismatch is True


def test_v3_stripping_and_v1_channel_spoof_rejected(tmp_path: Path) -> None:
    key, cert_der, cert_sha = _make_key_and_cert(kind="rsa")
    unsigned = _build_unsigned_zip(
        "com.example.oa.portal",
        extra_entries={"META-INF/channel_huawei": b"official_store", "META-INF/CERT.RSA": cert_der},
    )
    # 1) v2 claims v3 stripping protection (3) without v3 block present.
    stripped = _sign_zip_v2_v3(
        unsigned, key, cert_der, include_v2=True, include_v3=False, v2_strip_attr_v3=True
    )
    stripped_path = tmp_path / "stripped_v3.apk"
    stripped_path.write_bytes(stripped)
    assert verify_apk_v2_v3_signature(stripped_path).reason_code == "stripped_v3_detected"

    # 2) V1-only / unsigned ZIP with forged META-INF channel + report sign_sha256 must never exempt.
    v1_path = tmp_path / "v1_only_channel.apk"
    v1_path.write_bytes(unsigned)
    assert verify_apk_v2_v3_signature(v1_path).reason_code == "missing_signing_block"

    baseline = load_trusted_signer_baseline(_pinned_baseline("com.example.oa.portal", cert_sha))
    report = {
        "package_name": "com.example.oa.portal",
        "meta": {
            "sign_sha256": cert_sha,
            "schemes": ["v1"],
            "sample_sha256": hashlib.sha256(unsigned).hexdigest(),
        },
        "findings": [],
    }
    decision_no_apk = evaluate_sideload_trust(apk_report=report, apk_path=None, baseline=baseline)
    assert decision_no_apk.exempt is False
    assert decision_no_apk.signature_verified is False

    decision_with_v1 = evaluate_sideload_trust(apk_report=report, apk_path=v1_path, baseline=baseline)
    assert decision_with_v1.exempt is False
    assert decision_with_v1.impersonation_cert_mismatch is True


def test_shipped_baseline_bank_watch_entries_and_integrity_redaction(tmp_path: Path) -> None:
    baseline = load_trusted_signer_baseline()
    assert baseline.model_scope == MODEL_SCOPE_POLICY
    assert baseline.match_package("com.icbc") is not None
    assert baseline.match_package("com.icbc.sub") is not None
    assert baseline.match_package("com.icbcfake") is None

    # Report-only watch-only bank package with CERT-DEBUG surfaces static review only (not verified cert mismatch).
    report_debug_decision = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.icbc",
            "meta": {"certificates": [{"is_debug": True}]},
            "findings": [{"id": "CERT-DEBUG-0"}],
        },
        baseline=baseline,
    )
    assert report_debug_decision.exempt is False
    assert report_debug_decision.impersonation_cert_mismatch is False
    assert report_debug_decision.mismatch_reason is None
    assert report_debug_decision.static_cert_review_needed is True
    assert report_debug_decision.static_cert_review_reason == "unverified_report_debug_certificate"

    # Real debug-signed watch-only bank APK triggers verified cryptographic impersonation_cert_mismatch.
    dbg_key, dbg_cert_der, _dbg_sha = _make_key_and_cert(kind="rsa", common_name="Android Debug")
    dbg_signed = _sign_zip_v2_v3(_build_unsigned_zip("com.icbc"), dbg_key, dbg_cert_der, include_v2=True)
    dbg_apk_path = tmp_path / "bank_debug.apk"
    dbg_apk_path.write_bytes(dbg_signed)
    debug_decision = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.icbc",
            "meta": {"sample_sha256": hashlib.sha256(dbg_signed).hexdigest()},
            "findings": [],
        },
        apk_path=dbg_apk_path,
        baseline=baseline,
    )
    assert debug_decision.exempt is False
    assert debug_decision.impersonation_cert_mismatch is True
    assert debug_decision.mismatch_reason == "protected_package_cert_anomaly"

    # Watch-only bank package with valid non-debug v2 signature stays neutral (no false mismatch, no Layer-1 exempt).
    key, cert_der, _cert_sha = _make_key_and_cert(kind="rsa", common_name="Release Cert")
    signed = _sign_zip_v2_v3(_build_unsigned_zip("com.icbc"), key, cert_der, include_v2=True)
    apk_path = tmp_path / "bank_valid.apk"
    apk_path.write_bytes(signed)
    valid_decision = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.icbc",
            "meta": {"sample_sha256": hashlib.sha256(signed).hexdigest()},
            "findings": [],
        },
        apk_path=apk_path,
        baseline=baseline,
    )
    assert valid_decision.signature_verified is True
    assert valid_decision.exempt is False
    assert valid_decision.impersonation_cert_mismatch is False

    # Opaque error clears active exception chain (PR #334 contract).
    bad_path = tmp_path / "secret_path_marker.json"
    bad_path.write_bytes(b"{not-json")
    try:
        try:
            raise RuntimeError("caller_secret_context")
        except RuntimeError:
            load_trusted_signer_baseline(bad_path)
    except TrustedSignerBaselineError as exc:
        assert exc.__context__ is None
        assert exc.__cause__ is None
        assert "secret_path_marker" not in str(exc)
        assert "caller_secret_context" not in str(exc)
    else:
        pytest.fail("expected TrustedSignerBaselineError")


@pytest.mark.parametrize(
    ("installing", "initiating", "originating", "channel"),
    [
        ("com.xiaomi.market", "com.xiaomi.market", None, "official_store_receipt"),
        ("com.xiaomi.market", None, None, "other_install_source"),
        ("com.miui.packageinstaller", None, None, "other_install_source"),
        ("com.miui.packageinstaller", "com.xiaomi.market", None, "other_install_source"),
        ("com.xiaomi.market", "com.miui.packageinstaller", None, "other_install_source"),
        ("com.xiaomi.market", "com.xiaomi.market", "com.miui.packageinstaller", "other_install_source"),
        ("com.android.packageinstaller", "com.xiaomi.market", None, "other_install_source"),
        ("com.miui.packageinstaller", "com.android.browser", None, "browser_or_social_sideload"),
        ("com.miui.packageinstaller", None, "com.tencent.mm", "browser_or_social_sideload"),
    ],
)
def test_installer_intermediary_is_not_the_store(installing, initiating, originating, channel):
    # Even a STORE claim and explicit opt-in cannot turn an installer UI into a trusted market.
    context = {
        "capture_session_id": "sess-source-001",
        "install_update_time_ms": 1_700_000_000_000,
        "captured_at_ms": 1_700_000_004_000,
    }
    identity = {
        "package_name": "com.example.fixture",
        "sample_sha256": hashlib.sha256(b"sample").hexdigest(),
    }
    receipt = parse_install_source_receipt({
        **identity, **context,
        "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
        "initiating_package_name": initiating,
        "installing_package_name": installing,
        "originating_package_name": originating,
        "package_source": "PACKAGE_SOURCE_STORE",
        "collector_attestation": "trusted_ondevice_agent",
    })
    decision = evaluate_sideload_trust(
        apk_report={"meta": identity, "install_capture_context": context, "findings": []},
        install_source_receipt=receipt,
        allow_install_source_exemption=True,
    )
    assert decision.channel_class == channel
    assert decision.exempt is (channel == "official_store_receipt")


def test_layer2_install_source_receipt_policy() -> None:
    sample_sha = hashlib.sha256(b"synthetic-apk-bytes").hexdigest()
    capture_ctx = {
        "capture_session_id": "sess-policy-001",
        "install_update_time_ms": 1_700_000_000_000,
        "captured_at_ms": 1_700_000_005_000,
    }
    report = {
        "package_name": "com.alpha.hybrid.loader",
        "meta": {"package_name": "com.alpha.hybrid.loader", "sample_sha256": sample_sha},
        "install_capture_context": capture_ctx,
        "findings": [],
    }
    store_receipt = parse_install_source_receipt(
        {
            "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
            "sample_sha256": sample_sha,
            "package_name": "com.alpha.hybrid.loader",
            "initiating_package_name": "com.huawei.appmarket",
            "installing_package_name": "com.huawei.appmarket",
            "originating_package_name": None,
            "package_source": "PACKAGE_SOURCE_STORE",
            "collector_attestation": "trusted_ondevice_agent",
            "capture_session_id": "sess-policy-001",
            "install_update_time_ms": 1_700_000_000_000,
            "captured_at_ms": 1_700_000_004_000,
        }
    )
    # Disabled by default.
    d_default = evaluate_sideload_trust(apk_report=report, install_source_receipt=store_receipt)
    assert d_default.exempt is False
    assert d_default.channel_class == "official_store_receipt"

    # Enabled explicitly -> grants Layer-2 exemption.
    d_allowed = evaluate_sideload_trust(
        apk_report=report,
        install_source_receipt=store_receipt,
        allow_install_source_exemption=True,
    )
    assert d_allowed.exempt is True
    assert d_allowed.exemption_basis == "trusted_install_source_receipt"

    # Social / browser sideload never exempts even when allow_install_source_exemption=True.
    chat_receipt = parse_install_source_receipt(
        {
            "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
            "sample_sha256": sample_sha,
            "package_name": "com.alpha.hybrid.loader",
            "initiating_package_name": "com.tencent.mm",
            "installing_package_name": "com.tencent.mm",
            "originating_package_name": None,
            "package_source": "PACKAGE_SOURCE_LOCAL_FILE",
            "collector_attestation": "trusted_ondevice_agent",
            "capture_session_id": "sess-policy-001",
            "install_update_time_ms": 1_700_000_000_000,
            "captured_at_ms": 1_700_000_004_000,
        }
    )
    d_chat = evaluate_sideload_trust(
        apk_report=report,
        install_source_receipt=chat_receipt,
        allow_install_source_exemption=True,
    )
    assert d_chat.exempt is False
    assert d_chat.channel_class == "browser_or_social_sideload"

    # Untrusted collector attestation rejected.
    with pytest.raises(InstallSourceReceiptError):
        parse_install_source_receipt(
            {
                "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
                "sample_sha256": sample_sha,
                "package_name": "com.alpha.hybrid.loader",
                "initiating_package_name": None,
                "installing_package_name": "com.huawei.appmarket",
                "originating_package_name": None,
                "package_source": "PACKAGE_SOURCE_STORE",
                "collector_attestation": "self_reported_apk",
                "capture_session_id": "sess-policy-001",
                "install_update_time_ms": 1_700_000_000_000,
                "captured_at_ms": 1_700_000_004_000,
            }
        )


def test_manifest_extracts_non_exported_vpn_and_accessibility_services() -> None:
    manifest_xml = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.alpha.hybrid.loader">'
        "<application>"
        '<service android:name=".NetGuardService" android:exported="false" '
        'android:permission="android.permission.BIND_VPN_SERVICE">'
        '<intent-filter><action android:name="android.net.VpnService"/></intent-filter>'
        "</service>"
        '<service android:name=".AssistService" android:exported="false">'
        '<intent-filter><action android:name="android.accessibilityservice.AccessibilityService"/>'
        "</intent-filter>"
        "</service>"
        "</application>"
        "</manifest>"
    )
    ctx = FakeContext(manifest_xml=manifest_xml, package_name="com.alpha.hybrid.loader")
    report = pipeline.run(ctx, AnalysisConfig(online=False))
    assert report.meta.get("service_capabilities") == ["accessibility_service", "vpn_service"]


def test_redteam_m1_regressions_apksigner_tail_v31_sdk_range_and_manifest_uniqueness(
    tmp_path: Path,
) -> None:
    key, cert_der, cert_sha = _make_key_and_cert(kind="rsa")
    unsigned = _build_unsigned_zip("com.example.oa.portal")

    # P0-1: Official apksigner appends 4 trailing zero bytes to v2 signed_data.
    apksigner_v2 = _sign_zip_v2_v3(
        unsigned, key, cert_der, include_v2=True, v2_apksigner_zero_tail=True
    )
    p_v2 = tmp_path / "apksigner_tail.apk"
    p_v2.write_bytes(apksigner_v2)
    ver = verify_apk_v2_v3_signature(p_v2)
    assert ver.verified is True
    assert ver.signer_cert_sha256 == cert_sha

    # P1-1: Orphan v3.1 without v3.0 is rejected as stripped_v3_detected;
    # v3.0 carrying rotation_min_sdk_version without v3.1 is rejected as stripped_v31_detected.
    v31_apk = tmp_path / "with_v31.apk"
    v31_apk.write_bytes(
        _sign_zip_v2_v3(unsigned, key, cert_der, include_v2=True, include_v31_block=True)
    )
    assert verify_apk_v2_v3_signature(v31_apk).reason_code == "stripped_v3_detected"

    v3_rot_attr = tmp_path / "v3_rot_attr.apk"
    v3_rot_attr.write_bytes(
        _sign_zip_v2_v3(
            unsigned,
            key,
            cert_der,
            include_v2=False,
            include_v3=True,
            v3_max_sdk=32,
            v3_rotation_min_sdk_attr=True,
        )
    )
    assert verify_apk_v2_v3_signature(v3_rot_attr).reason_code == "stripped_v31_detected"

    # P1-2: v3 signer with capped max_sdk < 0x7FFFFFFF rejected (blocks higher-SDK signer stripping).
    v3_capped = tmp_path / "v3_capped_sdk.apk"
    v3_capped.write_bytes(
        _sign_zip_v2_v3(unsigned, key, cert_der, include_v2=False, include_v3=True, v3_max_sdk=32)
    )
    assert verify_apk_v2_v3_signature(v3_capped).reason_code == "v3_sdk_range_unsupported"

    # P1-3: signatures vs digests algorithm mismatch rejected.
    algo_mismatch = tmp_path / "algo_mismatch.apk"
    algo_mismatch.write_bytes(
        _sign_zip_v2_v3(unsigned, key, cert_der, include_v2=True, extra_digest_algo=0x0103)
    )
    assert verify_apk_v2_v3_signature(algo_mismatch).reason_code == "digest_algorithm_mismatch"

    # P0-2 / P0-5: Non-APK ZIP without AndroidManifest.xml and duplicate AndroidManifest.xml rejected.
    no_manifest_buf = io.BytesIO()
    with zipfile.ZipFile(no_manifest_buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("classes.dex", b"dex\n035\x00data")
    no_manifest_apk = tmp_path / "no_manifest.apk"
    no_manifest_apk.write_bytes(_sign_zip_v2_v3(no_manifest_buf.getvalue(), key, cert_der))
    assert verify_apk_v2_v3_signature(no_manifest_apk).reason_code == "missing_manifest"

    dup_buf = io.BytesIO()
    with zipfile.ZipFile(dup_buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b'<manifest package="com.example.oa.portal"/>')
        zf.writestr("AndroidManifest.xml", b'<manifest package="com.example.other"/>')
    dup_apk = tmp_path / "dup_manifest.apk"
    dup_apk.write_bytes(_sign_zip_v2_v3(dup_buf.getvalue(), key, cert_der))
    assert verify_apk_v2_v3_signature(dup_apk).reason_code == "ambiguous_manifest_entries"


def test_redteam_m1_regressions_layer1_layer2_binding_gaps_and_multi_app(tmp_path: Path) -> None:
    key, cert_der, cert_sha = _make_key_and_cert(kind="rsa")
    signed = _sign_zip_v2_v3(_build_unsigned_zip("com.example.oa.portal"), key, cert_der)
    apk_path = tmp_path / "oa_signed.apk"
    apk_path.write_bytes(signed)
    apk_sha = hashlib.sha256(signed).hexdigest()
    baseline = load_trusted_signer_baseline(_pinned_baseline("com.example.oa.portal", cert_sha))

    # P0-2: Missing report meta.sample_sha256 blocks Layer-1 exemption.
    d_missing_sha = evaluate_sideload_trust(
        apk_report={"package_name": "com.example.oa.portal", "meta": {}, "findings": []},
        apk_path=apk_path,
        baseline=baseline,
    )
    assert d_missing_sha.exempt is False
    assert d_missing_sha.verification_reason == "report_sample_sha256_missing"

    # P0-3: Mismatched apk_path vs report sample_sha256 cannot grant Layer-2 exemption.
    other_sha = hashlib.sha256(b"other-malicious-report").hexdigest()
    sess_ctx = {
        "capture_session_id": "sess-redteam-001",
        "install_update_time_ms": 1_700_000_000_000,
        "captured_at_ms": 1_700_000_005_000,
    }
    receipt_for_signed = parse_install_source_receipt(
        {
            "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
            "sample_sha256": apk_sha,
            "package_name": "com.example.oa.portal",
            "initiating_package_name": "com.huawei.appmarket",
            "installing_package_name": "com.huawei.appmarket",
            "originating_package_name": None,
            "package_source": "PACKAGE_SOURCE_STORE",
            "collector_attestation": "trusted_ondevice_agent",
            "capture_session_id": "sess-redteam-001",
            "install_update_time_ms": 1_700_000_000_000,
            "captured_at_ms": 1_700_000_004_000,
        }
    )
    d_mismatch = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.example.oa.portal",
            "meta": {"sample_sha256": other_sha},
            "install_capture_context": sess_ctx,
            "findings": [],
        },
        apk_path=apk_path,
        install_source_receipt=receipt_for_signed,
        allow_install_source_exemption=True,
    )
    assert d_mismatch.exempt is False
    assert d_mismatch.channel_class == "receipt_identity_mismatch"

    # P0-4: Spoofed installing_package_name with browser/social initiating_package_name never exempts.
    spoofed_receipt = parse_install_source_receipt(
        {
            "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
            "sample_sha256": apk_sha,
            "package_name": "com.alpha.hybrid.loader",
            "initiating_package_name": "com.tencent.mm",
            "installing_package_name": "com.android.vending",
            "originating_package_name": "com.android.chrome",
            "package_source": "PACKAGE_SOURCE_STORE",
            "collector_attestation": "trusted_ondevice_agent",
            "capture_session_id": "sess-redteam-001",
            "install_update_time_ms": 1_700_000_000_000,
            "captured_at_ms": 1_700_000_004_000,
        }
    )
    d_spoof = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.alpha.hybrid.loader",
            "meta": {"sample_sha256": apk_sha},
            "install_capture_context": sess_ctx,
            "findings": [],
        },
        install_source_receipt=spoofed_receipt,
        allow_install_source_exemption=True,
    )
    assert d_spoof.exempt is False
    assert d_spoof.channel_class == "browser_or_social_sideload"

    # P1-4: Operational/tool gap (e.g. size_exceeded / v3_rotation_unsupported) with cert_count=0
    # never triggers impersonation (preserves coverage gap only).
    for gap_reason in ("v3_rotation_unsupported", "size_exceeded", "central_directory_budget_exceeded"):
        gap_sig = ApkSignatureVerification(False, (), None, False, None, None, gap_reason)
        d_gap = evaluate_sideload_trust(
            apk_report={
                "package_name": "com.icbc",
                "meta": {"cert_count": 0, "certificates": []},
                "findings": [],
            },
            sig_verification=gap_sig,
        )
        assert d_gap.exempt is False
        assert d_gap.impersonation_cert_mismatch is False
        assert d_gap.mismatch_reason is None

    # P1-6: Single-segment wildcard prefix ("com.") and cross-entry overlaps rejected.
    with pytest.raises(TrustedSignerBaselineError):
        seal_trusted_signer_baseline(
            {
                "schema_version": TRUSTED_BASELINE_SCHEMA,
                "model_scope": MODEL_SCOPE_POLICY,
                "entries": [
                    {
                        "vendor_id": "too_broad",
                        "display_name": "Broad",
                        "package_names": [],
                        "package_prefixes": ["com."],
                        "trusted_cert_sha256s": [],
                        "verification_status": "package_claim_watch_only",
                    }
                ],
            }
        )
    with pytest.raises(TrustedSignerBaselineError):
        seal_trusted_signer_baseline(
            {
                "schema_version": TRUSTED_BASELINE_SCHEMA,
                "model_scope": MODEL_SCOPE_POLICY,
                "entries": [
                    {
                        "vendor_id": "v1",
                        "display_name": "V1",
                        "package_names": [],
                        "package_prefixes": ["com.alpha."],
                        "trusted_cert_sha256s": [],
                        "verification_status": "package_claim_watch_only",
                    },
                    {
                        "vendor_id": "v2",
                        "display_name": "V2",
                        "package_names": ["com.alpha.sub"],
                        "package_prefixes": [],
                        "trusted_cert_sha256s": [],
                        "verification_status": "package_claim_watch_only",
                    },
                ],
            }
        )

    # P1-8: Multi-<application> manifest cannot hide <service> capabilities.
    multi_app_manifest = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.alpha.hybrid.loader">'
        "<application/>"
        "<application>"
        '<service android:name=".HiddenVpn" android:exported="false" '
        'android:permission="android.permission.BIND_VPN_SERVICE"/>'
        "</application>"
        "</manifest>"
    )
    rep = pipeline.run(
        FakeContext(manifest_xml=multi_app_manifest, package_name="com.alpha.hybrid.loader"),
        AnalysisConfig(online=False),
    )
    assert rep.meta.get("service_capabilities") == ["vpn_service"]


def test_redteam3_m1_layer2_missing_sha_repack_conflict_and_single_fd_hash(tmp_path: Path) -> None:
    # Single-FD verify_apk_v2_v3_signature populates sample_sha256 even on unsigned/v1-only ZIPs.
    unsigned_bytes = _build_unsigned_zip("com.example.unsigned.app")
    unsigned_path = tmp_path / "unsigned.apk"
    unsigned_path.write_bytes(unsigned_bytes)
    sig_unsigned = verify_apk_v2_v3_signature(unsigned_path)
    assert sig_unsigned.verified is False
    assert sig_unsigned.reason_code == "missing_signing_block"
    assert sig_unsigned.sample_sha256 == hashlib.sha256(unsigned_bytes).hexdigest()

    # Layer-2 bypass regression: missing/null meta.sample_sha256 MUST NOT backfill from sig
    # and grant trusted_install_source_receipt exemption.
    key, cert_der, _cert_sha = _make_key_and_cert(kind="rsa")
    benign_pkg = "com.example.benign.store"
    benign_apk = _sign_zip_v2_v3(_build_unsigned_zip(benign_pkg), key, cert_der, include_v2=True)
    benign_path = tmp_path / "benign.apk"
    benign_path.write_bytes(benign_apk)
    benign_sig = verify_apk_v2_v3_signature(benign_path)
    assert benign_sig.verified is True and benign_sig.sample_sha256 is not None

    sess_ctx = {
        "capture_session_id": "sess-redteam3-001",
        "install_update_time_ms": 1_700_000_000_000,
        "captured_at_ms": 1_700_000_005_000,
    }
    store_receipt = parse_install_source_receipt(
        {
            "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
            "sample_sha256": benign_sig.sample_sha256,
            "package_name": benign_pkg,
            "initiating_package_name": "com.huawei.appmarket",
            "installing_package_name": "com.huawei.appmarket",
            "originating_package_name": None,
            "package_source": "PACKAGE_SOURCE_STORE",
            "collector_attestation": "trusted_ondevice_agent",
            "capture_session_id": "sess-redteam3-001",
            "install_update_time_ms": 1_700_000_000_000,
            "captured_at_ms": 1_700_000_004_000,
        }
    )
    d_missing_sha = evaluate_sideload_trust(
        apk_report={
            "package_name": benign_pkg,
            "meta": {"sample_sha256": None},
            "install_capture_context": sess_ctx,
            "findings": [],
        },
        sig_verification=benign_sig,
        install_source_receipt=store_receipt,
        allow_install_source_exemption=True,
    )
    assert d_missing_sha.exempt is False
    assert d_missing_sha.channel_class == "receipt_identity_mismatch"

    # Whitespace-padded sample_sha256 normalizes cleanly when matching.
    d_ws_sha = evaluate_sideload_trust(
        apk_report={
            "package_name": benign_pkg,
            "meta": {"sample_sha256": f"  {benign_sig.sample_sha256.upper()} \n"},
            "install_capture_context": sess_ctx,
            "findings": [],
        },
        sig_verification=benign_sig,
        install_source_receipt=store_receipt,
        allow_install_source_exemption=True,
    )
    assert d_ws_sha.exempt is True
    assert d_ws_sha.exemption_basis == "trusted_install_source_receipt"

    # Layer-2 must block exemption when repack_suspected or CERT-SUSPICIOUS is present.
    d_repack = evaluate_sideload_trust(
        apk_report={
            "package_name": benign_pkg,
            "meta": {
                "sample_sha256": benign_sig.sample_sha256,
                "repack_identity": {"verdict": "repack_suspected"},
            },
            "install_capture_context": sess_ctx,
            "findings": [{"id": "CERT-SUSPICIOUS-0"}],
        },
        sig_verification=benign_sig,
        install_source_receipt=store_receipt,
        allow_install_source_exemption=True,
    )
    assert d_repack.exempt is False

    # Conflicting top-level package_name vs meta.package_name cannot hide bank watch-only claim
    # when paired with a SHA-bound debug-signed APK.
    dbg_key, dbg_cert_der, _dbg_sha = _make_key_and_cert(kind="rsa", common_name="Android Debug")
    dbg_apk = _sign_zip_v2_v3(_build_unsigned_zip("com.icbc"), dbg_key, dbg_cert_der, include_v2=True)
    dbg_path = tmp_path / "conflict_debug.apk"
    dbg_path.write_bytes(dbg_apk)
    dbg_sig = verify_apk_v2_v3_signature(dbg_path)
    assert dbg_sig.verified is True and dbg_sig.is_debug_cert is True and dbg_sig.sample_sha256 is not None
    d_conflict = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.icbc",
            "meta": {
                "package_name": "com.benign.decoy",
                "sample_sha256": dbg_sig.sample_sha256,
            },
            "findings": [],
        },
        sig_verification=dbg_sig,
        install_source_receipt=store_receipt,
        allow_install_source_exemption=True,
    )
    assert d_conflict.exempt is False
    assert d_conflict.impersonation_cert_mismatch is True
    assert d_conflict.mismatch_reason == "protected_package_cert_anomaly"
    assert d_conflict.matched_vendor_id is not None


def _build_por_attr(
    lineage: list[tuple[Any, bytes, int]],
) -> bytes:
    """Build AOSP v3/v3.1 ProofOfRotation (0x3BA06F8C) matching official apksigner wire format.

    Each tuple in ``lineage`` is ``(private_key, cert_der, next_algo_id)`` where
    ``next_algo_id`` is the algorithm used by this node to sign its successor (0 on final node).
    Nodes follow uint32 version directly with NO outer list length prefix.
    """

    def _sign_level(key_obj: Any, algo_id: int, data: bytes) -> bytes:
        if algo_id == 0x0101:
            return key_obj.sign(
                data,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        if algo_id == 0x0103:
            return key_obj.sign(data, padding.PKCS1v15(), hashes.SHA256())
        if algo_id == 0x0201:
            return key_obj.sign(data, ec.ECDSA(hashes.SHA256()))
        raise ValueError("unsupported por algo")

    out = bytearray(struct.pack("<I", 1))
    prev_key = None
    prev_next_algo = 0
    for idx, (key_obj, c_der, next_algo) in enumerate(lineage):
        parent_algo = 0 if idx == 0 else prev_next_algo
        level_sd = _lp(c_der) + struct.pack("<I", parent_algo)
        sig_bytes = b"" if idx == 0 else _sign_level(prev_key, parent_algo, level_sd)
        lvl = _lp(level_sd) + struct.pack("<II", 0x17, next_algo) + _lp(sig_bytes)
        out += _lp(lvl)
        prev_key = key_obj
        prev_next_algo = next_algo
    return bytes(out)


def _sign_zip_v2_v3_v31_rotated(
    unsigned_zip: bytes,
    old_key: Any,
    old_cert_der: bytes,
    new_key: Any,
    new_cert_der: bytes,
    *,
    v3_max_sdk: int = 32,
    v31_min_sdk: int = 33,
    include_v31: bool = True,
    por_root_key: Any | None = None,
    por_root_cert_der: bytes | None = None,
    algo_id: int = 0x0101,
) -> bytes:
    eocd_pos = unsigned_zip.rfind(b"PK\x05\x06")
    assert eocd_pos > 0
    _d1, _d2, _e1, _e2, _cd_size, cd_offset = struct.unpack_from("<HHHHII", unsigned_zip, eocd_pos + 4)
    sec1 = unsigned_zip[:cd_offset]
    sec2 = unsigned_zip[cd_offset:eocd_pos]
    eocd = bytearray(unsigned_zip[eocd_pos:])
    content_digest = _merkle_sha256([sec1, sec2, bytes(eocd)])

    def _sign_data(key_obj: Any, data: bytes) -> bytes:
        return key_obj.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )

    def _pub_spki(key_obj: Any) -> bytes:
        return key_obj.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def _build_block(
        *,
        is_v3_family: bool,
        key_obj: Any,
        c_der: bytes,
        min_sdk: int,
        max_sdk: int,
        attrs_blob: bytes,
    ) -> bytes:
        digests = _lp(_lp(struct.pack("<I", algo_id) + _lp(content_digest)))
        certs = _lp(_lp(c_der))
        attrs = _lp(attrs_blob)
        if is_v3_family:
            sd = digests + certs + struct.pack("<II", min_sdk, max_sdk) + attrs
        else:
            sd = digests + certs + attrs + b"\x00\x00\x00\x00"
        sig = _sign_data(key_obj, sd)
        sigs = _lp(_lp(struct.pack("<I", algo_id) + _lp(sig)))
        if is_v3_family:
            signer = _lp(sd) + struct.pack("<II", min_sdk, max_sdk) + sigs + _lp(_pub_spki(key_obj))
        else:
            signer = _lp(sd) + sigs + _lp(_pub_spki(key_obj))
        return _lp(_lp(signer))

    pairs = bytearray()
    v2_attrs = _lp(struct.pack("<II", _STRIPPING_PROTECTION_ATTR_ID, 3))
    v2_blk = _build_block(
        is_v3_family=False, key_obj=old_key, c_der=old_cert_der, min_sdk=0, max_sdk=0, attrs_blob=v2_attrs
    )
    pairs += struct.pack("<QI", 4 + len(v2_blk), _APK_SIG_V2_BLOCK_ID) + v2_blk

    v3_attrs = _lp(struct.pack("<II", _ROTATION_MIN_SDK_VERSION_ATTR_ID, v31_min_sdk))
    v3_blk = _build_block(
        is_v3_family=True,
        key_obj=old_key,
        c_der=old_cert_der,
        min_sdk=24,
        max_sdk=v3_max_sdk,
        attrs_blob=v3_attrs,
    )
    pairs += struct.pack("<QI", 4 + len(v3_blk), _APK_SIG_V3_BLOCK_ID) + v3_blk

    if include_v31:
        root_k = por_root_key if por_root_key is not None else old_key
        root_c = por_root_cert_der if por_root_cert_der is not None else old_cert_der
        por_val = _build_por_attr([(root_k, root_c, algo_id), (new_key, new_cert_der, 0)])
        v31_attrs = _lp(struct.pack("<I", _PROOF_OF_ROTATION_ATTR_ID) + por_val)
        v31_blk = _build_block(
            is_v3_family=True,
            key_obj=new_key,
            c_der=new_cert_der,
            min_sdk=v31_min_sdk,
            max_sdk=0x7FFFFFFF,
            attrs_blob=v31_attrs,
        )
        pairs += struct.pack("<QI", 4 + len(v31_blk), _APK_SIG_V31_BLOCK_ID) + v31_blk

    block_size = len(pairs) + 24
    signing_block = (
        struct.pack("<Q", block_size)
        + bytes(pairs)
        + struct.pack("<Q", block_size)
        + _APK_SIG_BLOCK_MAGIC
    )
    struct.pack_into("<I", eocd, 16, cd_offset + len(signing_block))
    return sec1 + signing_block + sec2 + bytes(eocd)


def test_blindspot1_watch_only_zero_fp_on_genuine_signed_and_report_only_bank_apks(
    tmp_path: Path,
) -> None:
    """Default 0-pin package_claim_watch_only baseline must NEVER falsely flag genuine bank APKs."""
    default_baseline = load_trusted_signer_baseline()
    assert len(default_baseline.entries) == 17
    key, cert_der, cert_sha = _make_key_and_cert(kind="rsa", common_name="Official Bank Release")

    # Test representative entries including short-token cmb.pb, com.tencent.mm, and com.icbc.
    for entry in default_baseline.entries:
        pkg = entry.package_names[0] if entry.package_names else f"{entry.package_prefixes[0]}app"
        signed_bytes = _sign_zip_v2_v3(
            _build_unsigned_zip(pkg), key, cert_der, include_v2=True, include_v3=True
        )
        apk_path = tmp_path / f"{entry.vendor_id}.apk"
        apk_path.write_bytes(signed_bytes)
        apk_sha = hashlib.sha256(signed_bytes).hexdigest()

        # Simulate realistic official APK report: keytool OU=Unknown (CERT-SUSPICIOUS-0),
        # commercial SDK stack (repack_suspected), and androguard v2/v3 parser gap (cert_count=0).
        realistic_report = {
            "package_name": pkg,
            "meta": {
                "package_name": pkg,
                "sample_sha256": apk_sha,
                "sign_sha256": cert_sha,
                "cert_count": 0,
                "repack_identity": {"verdict": "repack_suspected"},
            },
            "findings": [{"id": "CERT-SUSPICIOUS-0"}],
        }

        # (a) With verified V2+V3 APK bytes under default baseline.
        d_verified = evaluate_sideload_trust(apk_report=realistic_report, apk_path=apk_path)
        assert d_verified.matched_vendor_id == entry.vendor_id
        assert d_verified.signature_verified is True
        assert d_verified.exempt is False
        assert d_verified.impersonation_cert_mismatch is False
        assert d_verified.mismatch_reason is None

        # (b) Report-only (sig is None) with sign_sha256 + heuristic CERT-SUSPICIOUS/repack.
        report_only = {
            "package_name": pkg,
            "meta": {
                "package_name": pkg,
                "sample_sha256": apk_sha,
                "sign_sha256": cert_sha,
                "cert_count": 1,
                "repack_identity": {"verdict": "repack_suspected"},
            },
            "findings": [{"id": "CERT-SUSPICIOUS-0"}],
        }
        d_rep = evaluate_sideload_trust(apk_report=report_only, apk_path=None)
        assert d_rep.matched_vendor_id == entry.vendor_id
        assert d_rep.exempt is False
        assert d_rep.impersonation_cert_mismatch is False
        assert d_rep.mismatch_reason is None


def test_blindspot2_api33_v2_v30_v31_key_rotation_coexistence_and_stripping(
    tmp_path: Path,
) -> None:
    """Verify AOSP API 33+ V2 + V3.0(max_sdk=32) + V3.1(min_sdk=33..MAX, PoR) coexistence."""
    old_key, old_cert_der, old_sha = _make_key_and_cert(kind="rsa", common_name="Vendor Key V1")
    new_key, new_cert_der, new_sha = _make_key_and_cert(kind="rsa", common_name="Vendor Key V2")
    rogue_key, rogue_cert_der, _rogue_sha = _make_key_and_cert(kind="rsa", common_name="Rogue Key")
    pkg = "com.example.oa.portal"
    unsigned = _build_unsigned_zip(pkg)

    # 1. Valid AOSP API 33+ rotated APK: V2 + V3.0(max_sdk=32, 0x559F8B02=33) + V3.1(33..MAX, PoR).
    rotated_bytes = _sign_zip_v2_v3_v31_rotated(
        unsigned, old_key, old_cert_der, new_key, new_cert_der
    )
    rotated_path = tmp_path / "api33_rotated.apk"
    rotated_path.write_bytes(rotated_bytes)
    rotated_sha = hashlib.sha256(rotated_bytes).hexdigest()

    ver = verify_apk_v2_v3_signature(rotated_path)
    assert ver.verified is True
    assert ver.reason_code == "verified"
    assert ver.verified_schemes == ("v2", "v3", "v3.1")
    assert ver.signer_cert_sha256 == new_sha
    assert ver.all_verified_signer_sha256s == (new_sha, old_sha)
    assert ver.signed_package_name == pkg
    assert ver.sample_sha256 == rotated_sha

    # Layer-1 exemption succeeds whether baseline pins the original (V2/V3.0) or rotated (V3.1) cert,
    # even when report carries heuristic CERT-SUSPICIOUS-0 or repack_suspected.
    report = {
        "package_name": pkg,
        "meta": {
            "package_name": pkg,
            "sample_sha256": rotated_sha,
            "repack_identity": {"verdict": "repack_suspected"},
        },
        "findings": [{"id": "CERT-SUSPICIOUS-0"}],
    }
    for pinned_sha in (old_sha, new_sha):
        bl = load_trusted_signer_baseline(_pinned_baseline(pkg, pinned_sha))
        dec = evaluate_sideload_trust(apk_report=report, apk_path=rotated_path, baseline=bl)
        assert dec.exempt is True
        assert dec.exemption_basis == "verified_apk_signer_baseline"
        assert dec.verified_signer_sha256 == new_sha
        assert dec.matched_baseline_cert_sha256s == (pinned_sha,)
        assert dec.to_dict()["matched_baseline_cert_sha256s"] == [pinned_sha]
        assert dec.impersonation_cert_mismatch is False

    # 2. Stripping V3.1 from real max_sdk=32 + 0x559F8B02=33 APK MUST yield stripped_v31_detected
    # (NOT v3_sdk_range_unsupported) and flag impersonation_cert_mismatch=True!
    stripped_bytes = _sign_zip_v2_v3_v31_rotated(
        unsigned, old_key, old_cert_der, new_key, new_cert_der, include_v31=False
    )
    stripped_path = tmp_path / "stripped_v31.apk"
    stripped_path.write_bytes(stripped_bytes)
    ver_stripped = verify_apk_v2_v3_signature(stripped_path)
    assert ver_stripped.verified is False
    assert ver_stripped.reason_code == "stripped_v31_detected"

    dec_stripped = evaluate_sideload_trust(
        apk_report={
            "package_name": pkg,
            "meta": {"package_name": pkg, "sample_sha256": hashlib.sha256(stripped_bytes).hexdigest()},
            "findings": [],
        },
        apk_path=stripped_path,
        baseline=load_trusted_signer_baseline(_pinned_baseline(pkg, old_sha)),
    )
    assert dec_stripped.exempt is False
    assert dec_stripped.impersonation_cert_mismatch is True
    assert dec_stripped.mismatch_reason == "pinned_package_signature_invalid"

    # 3. Unlinked V3.1 PoR root (rogue key != V3.0 signer) MUST fail with scheme_signer_mismatch.
    unlinked_bytes = _sign_zip_v2_v3_v31_rotated(
        unsigned,
        old_key,
        old_cert_der,
        new_key,
        new_cert_der,
        por_root_key=rogue_key,
        por_root_cert_der=rogue_cert_der,
    )
    unlinked_path = tmp_path / "unlinked_v31.apk"
    unlinked_path.write_bytes(unlinked_bytes)
    assert verify_apk_v2_v3_signature(unlinked_path).reason_code == "scheme_signer_mismatch"

    # 4. Non-contiguous SDK gap (V3.0 max_sdk=31 + V3.1 min_sdk=33) fails with v3_sdk_range_unsupported.
    gap_bytes = _sign_zip_v2_v3_v31_rotated(
        unsigned, old_key, old_cert_der, new_key, new_cert_der, v3_max_sdk=31, v31_min_sdk=33
    )
    gap_path = tmp_path / "sdk_gap_v31.apk"
    gap_path.write_bytes(gap_bytes)
    assert verify_apk_v2_v3_signature(gap_path).reason_code == "v3_sdk_range_unsupported"


# Verbatim minimal APK signed by official Android 15 apksigner.jar with RSA-2048 -> EC-P256
# key rotation (V2 + V3.0 minSdk=24..maxSdk=32 + V3.1 minSdk=33..MAX with ProofOfRotation).
_OFFICIAL_APKSIGNER_ROTATED_APK_ZLIB_B64 = (
    "eNrtm3s0VO0ex/dcXTLeNxRGxhByt4cRJTETSig1JIoaYxpiXIeUVxmKyKXDq+NSbilUpNxSLimXcYl0"
    "oYtKDqUieSlTmM6e6Lyd1ntW7z/vOmudsz9r/eZ59l5r72fm9zy/72//nlnbwRaFlgGEaEgkuPFs7igZ"
    "Qn2hSQMiAMXPM8jf29Oe7ue9hxnM0Qtj+xo9RAFoAFjDXjhHDKAzfOgsppkKw5+txwyjswN8mXr0AJ9g"
    "b5YfM0gvyJ9D5zA9VfTXAjAwMDAwMDAwMDAwMDAwMP8d+ErzbShmvsXHigX6Qf29kOmgIBPuDECGQgAA"
    "EWpX7K7ZbJ6V7r6R3ZqJOHhErugWJqnSbM8Drnm4i1pCsPwQEgAGIAOjkP1gFKIpF4VEIJFiwO1J5alt"
    "4ResQBxWTCtmQ8w0DoGQwADgMhIelMOinNAo6cW0/X4cLybHm0Hc6u/PIW4jgQRZnMFKkgGJRDI2NCQZ"
    "usriDKFD0GTh8AdXRyFUvh0OgQFQUYifoK+GEEdGIRBAwUMTbrTgkaBhklZ18lXpaEp90V3u1qShg5Gy"
    "l/du5Q1vxcx8llpREHijr+M+xiNfNb9PsfPSsac5Z0JqSB4h4pM1NmnGXRmxRRF3cM5rjAxa1S0kDhY2"
    "oN+dKSc42uAZW6z8Cp2lAzSD1tUFqmvi3M0tvNm/SGmP2YS9HU+ydnw6aspt6VTOJT4iPCNh5cbDejpG"
    "jvAkD4pU4xfTqepMisxm804t76pQ9p2wgao5/FOBh10vRtAhj1/6eY3XpjjZdaN+IexdvxlfG2ZtPijm"
    "ZGTqdC/q8impufb4QBlCOi63oCQvZLYWNFXrttZOZsm4qPx2L7P/vPQylNX+XQY7Q37agoQmFXFaGVQC"
    "FSEfKkqil6JlDG9fHxepDsOFPly5g6TwoCb64/Sb7+YMJfSdHnXfoqxmfapNW/iEbm2Z1fkDj1NcclKf"
    "JJyw+JVG3WeUFaF/nEKxPtXocbWu4W7Zk2j52MzcthW+/FRKxZhiYnNlj0RTtaKeKqps5LmU3Qnn6/Ys"
    "vMEp6rKVIZd9EkxnLSv8cyvCOJxq8v3UlJO6rGYVSy30J1ObLfQChne+TMdGip1GWdAm6WLncrIdSm5Z"
    "Y0+vtIfep+gatSs4t3IPjZY9s7cqrJcEVYxF1hKft5f/w4jKGAjKqa1rObSyzaG/IfzTehuqyCPnJqu6"
    "IJd87xcuN/i9aaXXSPe6CzxtJcm0trMZ4RZM8bNqM52Nu8+nRTM0aYtMdNwK+cynq7P3FlFXSECxIAoZ"
    "7t14PWohliSgGBFFzMcKANlK/wkF2vu8I6+Z1lgUL0JytnZi8H16FV/PXlf+8NJ9m+I0kJZJZ4ZJnDLG"
    "WDilXXQ8JDTyQ01VH1YbmSwgNiYYckuWtbe+aJJyWifQCdF92SMpq7tK7nj2he5h3bbunbmiRttZq6yB"
    "iwzPFCtWnEmC+GHtKeUWGyU3QnxGGR1zFufWovWxfLy9oJBbNhuz5ujSiOw3FyS5nSp/D9+HrS/2MHNZ"
    "de0tKPaJ46cxbJfWsdzwWZ3XKSeiqoKGfH1uwLkYnssnmpbj9Bb1RHBPT/D5D7aWoVypo+MyCWWVUXcz"
    "JwZDBHO6eR9YupaY0ypSI6bV11+sf+/HS3bt1zHKG3JUWKeOEOoAHIQ/DsIRkfkVRC9JVRiA+v2Q4UV+"
    "V18E8s+prxvkcZd5rzuB3Nmv4ttbYjp2x6tnDhTHikIT0WWGRqFAJZIiqDCvnTLfaueX7VriNoPvxJf8"
    "7+JLdv3xDVxAaazIl/GQiIWBUQgRFBVA9+J7VQjugyjnKzyaF7H4fpI/UsZzFhH/KxptrameOCPgLU4z"
    "uTQXXJtQTq+9ymHmzShLEXzbugRD0s2vrUs1vhOttj7w/jUO45lBQEdw/eM+ceObgP23vxW1AQCtkMrA"
    "xZhV+DxXQVXRTGGzetd+49JJgpRr6VQ9F6OE5jsoPEcSfQMsfPWdm1kTkwc+JCiqhz7Jc8rvbx0YjlMY"
    "fWPxAv1AGZqEz58/H4qA0uN+yBL8c02F0c6HJmgETn1w6vs/SH1CoZJdeCQUEgiteTosPH+t8AidLfv1"
    "oR3qMymMPYZgo6U2PynZ2K6hs/usLXmu9V4YtjFtImb8TEfILbeTWMHLoIaUVPK5QP7x9Bo+9+PA0B0w"
    "rkAvkWGfv3FXeo57jO14j/eRJzxed6J7pNjp5LWEJXPxamvqlB0enuOp+3x8srGXvx+RXVPuFKMKHKAc"
    "08qOT9QSvUp88PN2SqO7EzvwjeaEax+dcuuB542rocw0btTt5ClmimVcA2c2uVztiGfOxlTQlnJsiNI6"
    "49ndHc1LyqKYaK+usDAjj44Ggk8iPQ6vJbabZzQGO5KZ5kYpb6PTTQTto27vGn/J5XKfao0H2od7v7wU"
    "SPb9WbUqrsgnApXd9FLr0UcEi/hViGlQu3khQ66H2i/ubm1N5jy+unI9Ya6JNVSUPv2ycwm3P+Doa/82"
    "q96hDb2PkMSlobLkv1HIpFa/y/LeCdj0otj4RSiHeLR+iFyrZxHYskN4q79uGUUtVFvXvWjvDmDmqy8Q"
    "rrbglAOnnD9MOXLAfDx8rbqQx3KchArwr/PfVV44yVcTVfy+NRqO7y3NQl7rl+Kdj7IXh9Hk4/S321rI"
    "WSvkTGF6zTtW3XjUeIhXnpVLH3Rd15Wu4KJdkxt7ocxPtTjXS2e4ulJmiPeq0s325rTSC51Mpuxj5/Ar"
    "+PCoFfsycXemdiwPcBcUGzjHDJ/0TM1Lt/IQn8hUXn5s9ozGtXLCCXTddOj5mzsLOlh3L3Y52lC7CWbv"
    "wjXYrzMo42zlaMEghh161w5hSRVk1cXW6xWu1o+fUikRkeopVyZ5Xhm8V+x2haiZYf+hYPdIcsWzao3q"
    "9w74yhI362XukRUVz0IBeQlfVecdsZy6dGyD6aTPO5DPrD+5fSYmVpXjIRg7LQZXXn82IAck5pV4HzOI"
    "Cu8GwsDAwMDAwMDAwMD8L/3PT3GwJdK8WUSqrz/Dh0g2cLBFIGWA//QGwO9Eftns/YP3ARxsMdj5PUkE"
    "QBF2QOHHPwFI185h"
)


@pytest.mark.wallclock
def test_devin_review_pr337_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Lock all 9 PR #337 Devin Review findings against regressions."""
    # 1. Verbatim official Android-15 apksigner.jar rotated V2 + V3.0 + V3.1 (RSA -> EC) vector.
    official_bytes = zlib.decompress(base64.b64decode(_OFFICIAL_APKSIGNER_ROTATED_APK_ZLIB_B64))
    official_apk = tmp_path / "official_apksigner_rotated.apk"
    official_apk.write_bytes(official_bytes)
    official_ver = verify_apk_v2_v3_signature(official_apk)
    assert official_ver.verified is True
    assert official_ver.reason_code == "verified"
    assert official_ver.verified_schemes == ("v2", "v3", "v3.1")
    assert official_ver.signed_package_name == "com.example.apksigner.rotated"
    assert official_ver.signer_cert_sha256 == (
        "209a13957fcd07393b374ed8b359f43260202237e59da2bb0ca1c935165c262f"
    )
    assert official_ver.all_verified_signer_sha256s == (
        "209a13957fcd07393b374ed8b359f43260202237e59da2bb0ca1c935165c262f",
        "9b415731a3417771766d0acf208a740952fa15610a2d6512947bf809fd66fca5",
    )
    assert official_ver.sample_sha256 == (
        "86a16a52d5251dd233534bf42164cc6c7a457774a771267bcee0aedba29ab08c"
    )

    # Multi-hop synthetic PoR (RSA -> EC -> EC) with distinct per-hop algorithms verifies cleanly.
    k_a, c_a, sha_a = _make_key_and_cert(kind="rsa", common_name="Hop A")
    k_b, c_b, sha_b = _make_key_and_cert(kind="ec", common_name="Hop B")
    k_c, c_c, sha_c = _make_key_and_cert(kind="ec", common_name="Hop C")
    por_3hop = _build_por_attr([(k_a, c_a, 0x0103), (k_b, c_b, 0x0201), (k_c, c_c, 0)])
    shas_3hop, dbg_3hop = _asv._verify_proof_of_rotation(por_3hop, c_c)
    assert shas_3hop == (sha_a, sha_b, sha_c)
    assert dbg_3hop is False

    # 2. Manifest service scan resolves custom xmlns prefix, local binding, and rejects rebound URI.
    alt_ns_manifest = (
        '<manifest xmlns:a="http://schemas.android.com/apk/res/android" '
        'package="com.alpha.hybrid.loader">'
        "<application>"
        '<service a:name=".CustomPrefixVpn" a:permission="android.permission.BIND_VPN_SERVICE"/>'
        '<service xmlns:s="http://schemas.android.com/apk/res/android" s:name=".LocalNsAssist">'
        '<intent-filter><action s:name="android.accessibilityservice.AccessibilityService"/>'
        "</intent-filter></service>"
        "</application></manifest>"
    )
    rep_alt_ns = pipeline.run(
        FakeContext(manifest_xml=alt_ns_manifest, package_name="com.alpha.hybrid.loader"),
        AnalysisConfig(online=False),
    )
    assert rep_alt_ns.meta.get("service_capabilities") == ["accessibility_service", "vpn_service"]

    rebound_foreign_manifest = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.alpha.hybrid.loader">'
        "<application>"
        '<service xmlns:android="http://other.invalid/ns" '
        'android:permission="android.permission.BIND_VPN_SERVICE">'
        '<intent-filter><action android:name="android.net.VpnService"/></intent-filter>'
        "</service></application></manifest>"
    )
    rep_foreign = pipeline.run(
        FakeContext(manifest_xml=rebound_foreign_manifest, package_name="com.alpha.hybrid.loader"),
        AnalysisConfig(online=False),
    )
    assert "service_capabilities" not in rep_foreign.meta

    # 3. Mismatched APK SHA must NOT use wrong artifact's cert or tamper failure to flag impersonation.
    other_sha = hashlib.sha256(b"different-report-subject").hexdigest()
    wrong_tampered_sig = ApkSignatureVerification(
        False, (), None, False, None, hashlib.sha256(b"wrong-apk-file").hexdigest(), "signature_invalid"
    )
    d_watch_mismatch = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.icbc",
            "meta": {"package_name": "com.icbc", "sample_sha256": other_sha},
            "findings": [],
        },
        sig_verification=wrong_tampered_sig,
    )
    assert d_watch_mismatch.verification_reason == "apk_report_sha256_mismatch"
    assert d_watch_mismatch.exempt is False
    assert d_watch_mismatch.impersonation_cert_mismatch is False
    assert d_watch_mismatch.mismatch_reason is None

    pinned_bl = load_trusted_signer_baseline(_pinned_baseline("com.example.bank.pinned", sha_a))
    wrong_valid_sig = ApkSignatureVerification(
        True,
        ("v2",),
        sha_b,
        False,
        "com.example.bank.pinned",
        hashlib.sha256(b"other-valid-apk").hexdigest(),
        "verified",
        (sha_b,),
    )
    d_pin_mismatch = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.example.bank.pinned",
            "meta": {"package_name": "com.example.bank.pinned", "sample_sha256": other_sha},
            "findings": [],
        },
        sig_verification=wrong_valid_sig,
        baseline=pinned_bl,
    )
    assert d_pin_mismatch.verification_reason == "apk_report_sha256_mismatch"
    assert d_pin_mismatch.exempt is False
    assert d_pin_mismatch.impersonation_cert_mismatch is False
    assert d_pin_mismatch.mismatch_reason is None

    # 4. Same APK installed twice (official store vs later WeChat sideload) gets distinct verdicts;
    #    replaying Install 1's store receipt onto Install 2 or an unbound report fails closed.
    pkg = "com.example.dual.install"
    apk_bytes = _sign_zip_v2_v3(_build_unsigned_zip(pkg), k_a, c_a, include_v2=True)
    apk_file = tmp_path / "dual_install.apk"
    apk_file.write_bytes(apk_bytes)
    apk_sig = verify_apk_v2_v3_signature(apk_file)
    assert apk_sig.verified is True and apk_sig.sample_sha256 is not None

    store_receipt_1 = parse_install_source_receipt(
        {
            "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
            "sample_sha256": apk_sig.sample_sha256,
            "package_name": pkg,
            "initiating_package_name": "com.huawei.appmarket",
            "installing_package_name": "com.huawei.appmarket",
            "originating_package_name": None,
            "package_source": "PACKAGE_SOURCE_STORE",
            "collector_attestation": "trusted_ondevice_agent",
            "capture_session_id": "sess-case1-store",
            "install_update_time_ms": 1_700_000_000_000,
            "captured_at_ms": 1_700_000_010_000,
        }
    )
    sideload_receipt_2 = parse_install_source_receipt(
        {
            "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
            "sample_sha256": apk_sig.sample_sha256,
            "package_name": pkg,
            "initiating_package_name": "com.tencent.mm",
            "installing_package_name": "com.tencent.mm",
            "originating_package_name": None,
            "package_source": "PACKAGE_SOURCE_LOCAL_FILE",
            "collector_attestation": "trusted_ondevice_agent",
            "capture_session_id": "sess-case2-wechat",
            "install_update_time_ms": 1_700_086_400_000,
            "captured_at_ms": 1_700_086_410_000,
        }
    )
    report_install_1 = {
        "package_name": pkg,
        "meta": {"package_name": pkg, "sample_sha256": apk_sig.sample_sha256},
        "install_capture_context": {
            "capture_session_id": "sess-case1-store",
            "install_update_time_ms": 1_700_000_000_000,
            "captured_at_ms": 1_700_000_012_000,
        },
        "findings": [],
    }
    report_install_2 = {
        "package_name": pkg,
        "meta": {"package_name": pkg, "sample_sha256": apk_sig.sample_sha256},
        "install_capture_context": {
            "capture_session_id": "sess-case2-wechat",
            "install_update_time_ms": 1_700_086_400_000,
            "captured_at_ms": 1_700_086_415_000,
        },
        "findings": [],
    }
    report_unbound = {
        "package_name": pkg,
        "meta": {"package_name": pkg, "sample_sha256": apk_sig.sample_sha256},
        "findings": [],
    }
    d_inst1 = evaluate_sideload_trust(
        apk_report=report_install_1,
        sig_verification=apk_sig,
        install_source_receipt=store_receipt_1,
        allow_install_source_exemption=True,
    )
    assert d_inst1.exempt is True
    assert d_inst1.channel_class == "official_store_receipt"

    d_inst2 = evaluate_sideload_trust(
        apk_report=report_install_2,
        sig_verification=apk_sig,
        install_source_receipt=sideload_receipt_2,
        allow_install_source_exemption=True,
    )
    assert d_inst2.exempt is False
    assert d_inst2.channel_class == "browser_or_social_sideload"

    d_replay = evaluate_sideload_trust(
        apk_report=report_install_2,
        sig_verification=apk_sig,
        install_source_receipt=store_receipt_1,
        allow_install_source_exemption=True,
    )
    assert d_replay.exempt is False
    assert d_replay.channel_class == "receipt_session_mismatch"

    d_unbound = evaluate_sideload_trust(
        apk_report=report_unbound,
        sig_verification=apk_sig,
        install_source_receipt=store_receipt_1,
        allow_install_source_exemption=True,
    )
    assert d_unbound.exempt is False
    assert d_unbound.channel_class == "receipt_session_mismatch"

    # 5. Sole non-canonical NUL-suffixed AndroidManifest.xml member MUST be rejected.
    #    (Python ZipInfo truncates at NUL during writestr, so patch placeholder bytes directly.)
    nul_buf = io.BytesIO()
    with zipfile.ZipFile(nul_buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xmlXXXXX", b'<manifest package="com.example.nul"/>')
    raw_nul_zip = nul_buf.getvalue().replace(
        b"AndroidManifest.xmlXXXXX", b"AndroidManifest.xml\x00tail"
    )
    assert b"AndroidManifest.xml\x00tail" in raw_nul_zip
    nul_apk = tmp_path / "sole_nul_manifest.apk"
    nul_apk.write_bytes(_sign_zip_v2_v3(raw_nul_zip, k_a, c_a, include_v2=True))
    assert verify_apk_v2_v3_signature(nul_apk).reason_code == "ambiguous_manifest_entries"

    # 6. Central directory byte & entry budget rejected BEFORE allocating index entries.
    multi_buf = io.BytesIO()
    with zipfile.ZipFile(multi_buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b'<manifest package="com.example.cd"/>')
        zf.writestr("assets/a.txt", b"1")
        zf.writestr("assets/b.txt", b"2")
    cd_apk = tmp_path / "cd_budget.apk"
    cd_apk.write_bytes(_sign_zip_v2_v3(multi_buf.getvalue(), k_a, c_a, include_v2=True))
    assert (
        verify_apk_v2_v3_signature(cd_apk, max_cd_entries=2).reason_code
        == "central_directory_budget_exceeded"
    )
    assert (
        verify_apk_v2_v3_signature(cd_apk, max_cd_bytes=64).reason_code
        == "central_directory_budget_exceeded"
    )

    # 7. In-place same-length overwrite mid-verification can NEVER splice old SHA with new package.
    apk_old_bytes = _sign_zip_v2_v3(_build_unsigned_zip("com.example.pkg.aaa"), k_a, c_a)
    apk_new_bytes = _sign_zip_v2_v3(_build_unsigned_zip("com.example.pkg.bbb"), k_a, c_a)
    assert len(apk_old_bytes) == len(apk_new_bytes)
    sha_old = hashlib.sha256(apk_old_bytes).hexdigest()

    # 7a. Overwrite right after _locate_zip_sections -> Merkle verification MUST reject!
    race_apk = tmp_path / "race_inplace.apk"
    race_apk.write_bytes(apk_old_bytes)
    orig_locate = _asv._locate_zip_sections

    def _mutate_after_locate(*args: Any, **kwargs: Any) -> Any:
        res = orig_locate(*args, **kwargs)
        race_apk.write_bytes(apk_new_bytes)
        return res

    monkeypatch.setattr(_asv, "_locate_zip_sections", _mutate_after_locate)
    ver_race1 = verify_apk_v2_v3_signature(race_apk)
    assert ver_race1.verified is False
    assert ver_race1.reason_code == "content_digest_mismatch"
    monkeypatch.setattr(_asv, "_locate_zip_sections", orig_locate)

    # 7b. Overwrite right after _compute_merkle_digests_and_file_sha256 -> manifest comes from
    #     already-hashed in-memory slice so SHA and package remain strictly atomic (old + aaa).
    race_apk.write_bytes(apk_old_bytes)
    orig_merkle = _asv._compute_merkle_digests_and_file_sha256

    def _mutate_after_merkle(*args: Any, **kwargs: Any) -> Any:
        res = orig_merkle(*args, **kwargs)
        race_apk.write_bytes(apk_new_bytes)
        return res

    monkeypatch.setattr(_asv, "_compute_merkle_digests_and_file_sha256", _mutate_after_merkle)
    ver_race2 = verify_apk_v2_v3_signature(race_apk)
    assert ver_race2.verified is True
    assert ver_race2.sample_sha256 == sha_old
    assert ver_race2.signed_package_name == "com.example.pkg.aaa"

    # 8. Legacy report missing meta.sample_sha256 MUST NOT attribute an unbound APK's tamper error
    #    as impersonation (keeps coverage gap report_sample_sha256_missing only).
    d_legacy_watch = evaluate_sideload_trust(
        apk_report={"package_name": "com.icbc", "meta": {}, "findings": []},
        sig_verification=wrong_tampered_sig,
    )
    assert d_legacy_watch.verification_reason == "report_sample_sha256_missing"
    assert d_legacy_watch.exempt is False
    assert d_legacy_watch.impersonation_cert_mismatch is False
    assert d_legacy_watch.mismatch_reason is None

    d_legacy_pinned = evaluate_sideload_trust(
        apk_report={"package_name": "com.example.bank.pinned", "meta": {}, "findings": []},
        sig_verification=wrong_tampered_sig,
        baseline=pinned_bl,
    )
    assert d_legacy_pinned.verification_reason == "report_sample_sha256_missing"
    assert d_legacy_pinned.exempt is False
    assert d_legacy_pinned.impersonation_cert_mismatch is False
    assert d_legacy_pinned.mismatch_reason is None

    # 9. Namespace-aware service scan MUST stay O(N) on dense xmlns prefix declarations x services.
    ns_decls = " ".join(f'xmlns:p{i}="http://ns{i}.invalid"' for i in range(4000))
    services_xml = "".join(f'<service android:name=".S{i}"/>' for i in range(4000))
    dense_manifest = (
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" {ns_decls} '
        'package="com.alpha.hybrid.loader"><application>'
        f'{services_xml}<service android:name=".V" android:permission="android.permission.BIND_VPN_SERVICE"/>'
        "</application></manifest>"
    )
    from fxapk.analyzers.manifest import _extract_service_capabilities_ns_aware
    from fxapk.core.xmlutil import safe_fromstring

    dense_root = safe_fromstring(dense_manifest)
    t0 = time.monotonic()
    caps = _extract_service_capabilities_ns_aware(dense_root)
    elapsed = time.monotonic() - t0
    assert caps == ["vpn_service"]
    assert elapsed < 0.5, f"Namespace service scan became quadratic: {elapsed:.3f}s"

    # 10. Legacy report missing both top-level package_name and meta.package_name MUST NOT gain
    #     Layer-1 exemption even with matching SHA-256 and pinned APK signer.
    pinned_dual = load_trusted_signer_baseline(_pinned_baseline(pkg, sha_a))
    d_missing_pkg = evaluate_sideload_trust(
        apk_report={"meta": {"sample_sha256": apk_sig.sample_sha256}, "findings": []},
        sig_verification=apk_sig,
        baseline=pinned_dual,
    )
    assert d_missing_pkg.exempt is False
    assert d_missing_pkg.verification_reason == "report_package_missing"
    assert d_missing_pkg.impersonation_cert_mismatch is False

    # 11. Report-only pinned entries with repack_suspected / CERT-SUSPICIOUS or unverified
    #     meta.sign_sha256 MUST stay separate from verified cryptographic impersonation_cert_mismatch.
    d_pin_repack = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.example.bank.pinned",
            "meta": {
                "package_name": "com.example.bank.pinned",
                "repack_identity": {"verdict": "repack_suspected"},
            },
            "findings": [{"id": "CERT-SUSPICIOUS-0"}],
        },
        apk_path=None,
        baseline=pinned_bl,
    )
    assert d_pin_repack.exempt is False
    assert d_pin_repack.impersonation_cert_mismatch is False
    assert d_pin_repack.mismatch_reason is None
    assert d_pin_repack.static_cert_review_needed is True
    assert d_pin_repack.static_cert_review_reason == "unverified_report_repack_or_suspicious_cert"
    assert d_pin_repack.to_dict()["static_cert_review_needed"] is True

    d_pin_unverified_sha = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.example.bank.pinned",
            "meta": {"package_name": "com.example.bank.pinned", "sign_sha256": sha_b},
            "findings": [],
        },
        apk_path=None,
        baseline=pinned_bl,
    )
    assert d_pin_unverified_sha.exempt is False
    assert d_pin_unverified_sha.impersonation_cert_mismatch is False
    assert d_pin_unverified_sha.mismatch_reason is None
    assert d_pin_unverified_sha.static_cert_review_needed is True
    assert d_pin_unverified_sha.static_cert_review_reason == "unverified_report_signer_mismatch"

    # 12. Signing-block pair count cap & multi-signer early exit abort BEFORE scanning trailing garbage.
    base_unsigned = _build_unsigned_zip("com.example.cap.test")
    eocd_pos = base_unsigned.rfind(b"PK\x05\x06")
    _d1, _d2, _e1, _e2, _cd_size, cd_offset = struct.unpack_from(
        "<HHHHII", base_unsigned, eocd_pos + 4
    )
    sec1, sec2 = base_unsigned[:cd_offset], base_unsigned[cd_offset:eocd_pos]

    # 12a. 1025 valid 12-byte unknown pairs followed immediately by malformed 3-byte tail:
    #      early exit at pair 1025 yields signing_block_budget_exceeded (NOT invalid_signing_block).
    excess_pairs = bytearray()
    for i in range(_asv.MAX_SIGNING_BLOCK_PAIRS + 1):
        excess_pairs += struct.pack("<QI", 4, 0x10000000 + i)
    excess_pairs += b"\xff\xff\xff"
    blk_sz = len(excess_pairs) + 24
    excess_sig_block = (
        struct.pack("<Q", blk_sz)
        + bytes(excess_pairs)
        + struct.pack("<Q", blk_sz)
        + _APK_SIG_BLOCK_MAGIC
    )
    eocd_excess = bytearray(base_unsigned[eocd_pos:])
    struct.pack_into("<I", eocd_excess, 16, cd_offset + len(excess_sig_block))
    excess_apk = tmp_path / "excess_pairs.apk"
    excess_apk.write_bytes(sec1 + excess_sig_block + sec2 + bytes(eocd_excess))
    assert verify_apk_v2_v3_signature(excess_apk).reason_code == "signing_block_budget_exceeded"

    # 12b. Eleven valid V2 signer framing entries followed by truncated 3-byte 12th signer garbage:
    #      early exit on signer #11 (> _MAX_V2_SIGNERS=10) yields ambiguous_multiple_signers.
    eleven_signers_plus_junk = (
        b"".join(_lp(f"signer-{i}-body".encode("ascii")) for i in range(11))
        + b"\x01\x02\x03"
    )
    v2_multi_payload = _lp(eleven_signers_plus_junk)
    multi_pair = struct.pack("<QI", 4 + len(v2_multi_payload), _APK_SIG_V2_BLOCK_ID) + v2_multi_payload
    multi_sz = len(multi_pair) + 24
    multi_sig_block = (
        struct.pack("<Q", multi_sz)
        + multi_pair
        + struct.pack("<Q", multi_sz)
        + _APK_SIG_BLOCK_MAGIC
    )
    eocd_multi = bytearray(base_unsigned[eocd_pos:])
    struct.pack_into("<I", eocd_multi, 16, cd_offset + len(multi_sig_block))
    multi_apk = tmp_path / "multi_signer_early_exit.apk"
    multi_apk.write_bytes(sec1 + multi_sig_block + sec2 + bytes(eocd_multi))
    assert verify_apk_v2_v3_signature(multi_apk).reason_code == "ambiguous_multiple_signers"


def _build_binary_axml(
    *,
    root_tag: str = "manifest",
    attrs: list[tuple[int, str, str | None, int, str | None]] | None = None,
    utf16: bool = False,
    include_resource_map: bool = True,
    include_namespaces: bool = True,
) -> bytes:
    """Build a synthetic Android binary AXML payload for P1-4 parser testing.

    Each item in ``attrs`` is ``(ns_idx, name, raw_str_or_none, val_type, typed_str_or_none)``.
    """
    pool_strings: list[str] = []

    def _intern(s: str | None) -> int:
        if s is None:
            return 0xFFFFFFFF
        if s not in pool_strings:
            pool_strings.append(s)
        return pool_strings.index(s)

    root_name_idx = _intern(root_tag)
    ns_pfx_idx = _intern("android") if include_namespaces else 0xFFFFFFFF
    ns_uri_idx = _intern("http://schemas.android.com/apk/res/android") if include_namespaces else 0xFFFFFFFF

    encoded_attrs: list[tuple[int, int, int, int, int]] = []
    for ns_idx, a_name, raw_s, v_type, typed_s in attrs or []:
        name_idx = _intern(a_name)
        raw_idx = _intern(raw_s)
        data_idx = _intern(typed_s) if v_type == 0x03 else 0
        encoded_attrs.append((ns_idx, name_idx, raw_idx, v_type, data_idx))

    sdata = bytearray()
    offsets: list[int] = []
    for s in pool_strings:
        offsets.append(len(sdata))
        if utf16:
            b = s.encode("utf-16-le")
            sdata += struct.pack("<H", len(s)) + b + b"\x00\x00"
        else:
            b = s.encode("utf-8")
            sdata += bytes([len(s) & 0x7F, len(b) & 0x7F]) + b + b"\x00"
    while len(sdata) % 4:
        sdata += b"\x00"

    sc = len(pool_strings)
    strings_start = 28 + 4 * sc
    flags = 0 if utf16 else 0x100
    sp_fields = struct.pack("<IIIII", sc, 0, flags, strings_start, 0)
    sp_offsets = b"".join(struct.pack("<I", o) for o in offsets)
    sp_payload = sp_fields + sp_offsets + bytes(sdata)
    sp_chunk = struct.pack("<HHI", 0x0001, 28, 8 + len(sp_payload)) + sp_payload

    chunks = bytearray(sp_chunk)
    if include_resource_map:
        chunks += struct.pack("<HHII", 0x0180, 8, 12, 0x0101021B)
    if include_namespaces:
        chunks += struct.pack("<HHIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, ns_pfx_idx)
        chunks += struct.pack("<I", ns_uri_idx)

    attr_bytes = b"".join(
        struct.pack("<IIIHBBI", ns_idx, name_idx, raw_idx, 8, 0, v_type, data_idx)
        for ns_idx, name_idx, raw_idx, v_type, data_idx in encoded_attrs
    )
    se_size = 16 + 20 + len(attr_bytes)
    node = struct.pack("<HHIII", 0x0102, 16, se_size, 1, 0xFFFFFFFF)
    attr_ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, root_name_idx, 20, 20, len(encoded_attrs), 0, 0, 0)
    chunks += node + attr_ext + attr_bytes
    return struct.pack("<HHI", 0x0003, 8, 8 + len(chunks)) + bytes(chunks)


def _sign_bytes_for_algo(key: Any, algo_id: int, data: bytes) -> bytes:
    if algo_id == 0x0101:
        return key.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
    if algo_id == 0x0102:
        return key.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64),
            hashes.SHA512(),
        )
    if algo_id in (0x0103, 0x0421):
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    if algo_id in (0x0201, 0x0423):
        return key.sign(data, ec.ECDSA(hashes.SHA256()))
    raise ValueError(f"unsupported algo {algo_id:#x}")


def _verity_sha256_digest(sections: list[bytes]) -> bytes:
    stream = b"".join(sections)
    total_len = len(stream)
    rem = len(stream) % 4096
    padded = stream + (b"\x00" * (4096 - rem) if rem else b"")
    if not padded:
        padded = b"\x00" * 4096
    salt = b"\x00" * 8
    level = b"".join(
        hashlib.sha256(salt + padded[i : i + 4096]).digest()
        for i in range(0, len(padded), 4096)
    )
    while len(level) > 32:
        lrem = len(level) % 4096
        if lrem:
            level += b"\x00" * (4096 - lrem)
        level = b"".join(
            hashlib.sha256(salt + level[i : i + 4096]).digest()
            for i in range(0, len(level), 4096)
        )
    return level + struct.pack("<Q", total_len)


def _merkle_digest(hash_name: str, sections: list[bytes]) -> bytes:
    chunk_digests: list[bytes] = []
    for sec in sections:
        pos = 0
        while pos < len(sec):
            chunk = sec[pos : pos + 1024 * 1024]
            h = hashlib.new(hash_name)
            h.update(b"\xa5" + struct.pack("<I", len(chunk)) + chunk)
            chunk_digests.append(h.digest())
            pos += 1024 * 1024
    top = hashlib.new(hash_name)
    top.update(b"\x5a" + struct.pack("<I", len(chunk_digests)) + b"".join(chunk_digests))
    return top.digest()


def _build_custom_v2_apk(
    unsigned_zip: bytes,
    signers: list[dict[str, Any]],
    *,
    extra_pairs: Sequence[tuple[int, bytes]] = (),
    scheme_block_id: int = _APK_SIG_V2_BLOCK_ID,
    is_v3: bool = False,
) -> bytes:
    eocd_pos = unsigned_zip.rfind(b"PK\x05\x06")
    assert eocd_pos > 0
    _d1, _d2, _e1, _e2, _cd_size, cd_offset = struct.unpack_from("<HHHHII", unsigned_zip, eocd_pos + 4)
    sec1 = unsigned_zip[:cd_offset]
    sec2 = unsigned_zip[cd_offset:eocd_pos]
    eocd = bytearray(unsigned_zip[eocd_pos:])
    d256 = _merkle_digest("sha256", [sec1, sec2, bytes(eocd)])
    d512 = _merkle_digest("sha512", [sec1, sec2, bytes(eocd)])
    dverity = _verity_sha256_digest([sec1, sec2, bytes(eocd)])

    signer_blobs: list[bytes] = []
    for spec in signers:
        key = spec["key"]
        cert_der = spec["cert_der"]
        algos: list[int] = spec["algos"]
        tamper_sig_algo: int | None = spec.get("tamper_sig_algo")
        tamper_digest_algo: int | None = spec.get("tamper_digest_algo")
        attr_count: int = spec.get("attr_count", 0)

        digest_items = bytearray()
        for aid in algos:
            if aid in (0x0102, 0x0104, 0x0202):
                d = d512
            elif aid in (0x0421, 0x0423, 0x0425):
                d = dverity
            else:
                d = d256
            if tamper_digest_algo == aid:
                d = bytes([d[0] ^ 0xFF]) + d[1:]
            digest_items += _lp(struct.pack("<I", aid) + _lp(d))

        attrs_blob = bytearray()
        for idx in range(attr_count):
            attrs_blob += _lp(struct.pack("<II", 0x12340000 + idx, idx))

        digests = _lp(bytes(digest_items))
        certs = _lp(_lp(cert_der))
        attrs = _lp(bytes(attrs_blob))
        if is_v3:
            sd = digests + certs + struct.pack("<II", 28, 36) + attrs
        else:
            sd = digests + certs + attrs + b"\x00\x00\x00\x00"

        sig_items = bytearray()
        for aid in algos:
            sb = _sign_bytes_for_algo(key, aid, sd)
            if tamper_sig_algo == aid:
                sb = bytes([sb[0] ^ 0xFF]) + sb[1:]
            sig_items += _lp(struct.pack("<I", aid) + _lp(sb))

        pub_spki = spec.get(
            "pub_spki",
            key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            ),
        )
        if is_v3:
            signer = _lp(sd) + struct.pack("<II", 28, 36) + _lp(bytes(sig_items)) + _lp(pub_spki)
        else:
            signer = _lp(sd) + _lp(bytes(sig_items)) + _lp(pub_spki)
        signer_blobs.append(_lp(signer))

    scheme_payload = _lp(b"".join(signer_blobs))
    pairs = bytearray()
    for pid, pval in extra_pairs:
        pairs += struct.pack("<QI", 4 + len(pval), pid) + pval
    pairs += struct.pack("<QI", 4 + len(scheme_payload), scheme_block_id) + scheme_payload

    block_size = len(pairs) + 24
    signing_block = (
        struct.pack("<Q", block_size)
        + bytes(pairs)
        + struct.pack("<Q", block_size)
        + _APK_SIG_BLOCK_MAGIC
    )
    struct.pack_into("<I", eocd, 16, cd_offset + len(signing_block))
    return sec1 + signing_block + sec2 + bytes(eocd)


def test_p0_7_receipt_post_init_and_layer2_pinned_mismatch_blocked() -> None:
    from fxapk.core.sideload_trust import InstallSourceReceipt

    sha = hashlib.sha256(b"p0-7-sample").hexdigest()
    valid_kwargs: dict[str, Any] = {
        "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
        "sample_sha256": sha,
        "package_name": "com.example.pinned.oa",
        "initiating_package_name": "com.huawei.appmarket",
        "installing_package_name": "com.huawei.appmarket",
        "originating_package_name": None,
        "package_source": "PACKAGE_SOURCE_STORE",
        "collector_attestation": "trusted_ondevice_agent",
        "capture_session_id": "sess-p07-0001",
        "install_update_time_ms": 1_700_000_000_000,
        "captured_at_ms": 1_700_000_005_000,
    }
    assert InstallSourceReceipt(**valid_kwargs).package_name == "com.example.pinned.oa"

    for bad_patch in (
        {"collector_attestation": "forged_agent"},
        {"sample_sha256": sha.upper()},
        {"sample_sha256": "not-hex"},
        {"package_name": "   "},
        {"install_update_time_ms": True},
        {"captured_at_ms": 1_700_000_000_000 - 1},
        {"captured_at_ms": 10_000_000_000_000},
    ):
        with pytest.raises(InstallSourceReceiptError):
            InstallSourceReceipt(**{**valid_kwargs, **bad_patch})

    pin_sha = hashlib.sha256(b"pinned-cert").hexdigest()
    other_sha = hashlib.sha256(b"other-cert").hexdigest()
    baseline = load_trusted_signer_baseline(_pinned_baseline("com.example.pinned.oa", pin_sha))
    receipt = parse_install_source_receipt(valid_kwargs)
    sess_ctx = {
        "capture_session_id": "sess-p07-0001",
        "install_update_time_ms": 1_700_000_000_000,
        "captured_at_ms": 1_700_000_006_000,
    }

    # Omitting --apk with mismatched meta.sign_sha256 must NOT grant Layer-2 exemption.
    d_bad_pin = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.example.pinned.oa",
            "meta": {
                "package_name": "com.example.pinned.oa",
                "sample_sha256": sha,
                "sign_sha256": other_sha,
            },
            "install_capture_context": sess_ctx,
            "findings": [],
        },
        baseline=baseline,
        install_source_receipt=receipt,
        allow_install_source_exemption=True,
    )
    assert d_bad_pin.exempt is False
    assert d_bad_pin.static_cert_review_needed is True

    # Omitting --apk AND omitting meta.sign_sha256 on a pinned vendor also blocks Layer-2 exemption.
    d_missing_pin = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.example.pinned.oa",
            "meta": {"package_name": "com.example.pinned.oa", "sample_sha256": sha},
            "install_capture_context": sess_ctx,
            "findings": [],
        },
        baseline=baseline,
        install_source_receipt=receipt,
        allow_install_source_exemption=True,
    )
    assert d_missing_pin.exempt is False

    # Matching meta.sign_sha256 with clean pinned report allows Layer-2 store exemption.
    d_good_pin = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.example.pinned.oa",
            "meta": {
                "package_name": "com.example.pinned.oa",
                "sample_sha256": sha,
                "sign_sha256": pin_sha,
            },
            "install_capture_context": sess_ctx,
            "findings": [],
        },
        baseline=baseline,
        install_source_receipt=receipt,
        allow_install_source_exemption=True,
    )
    assert d_good_pin.exempt is True
    assert d_good_pin.exemption_basis == "trusted_install_source_receipt"


def test_p1_1_non_utf8_dn_debug_cert_and_invalid_x509_version_no_crash(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Android Debug XX")])
    base_cert = (
        x509.CertificateBuilder()
        .subject_name(dn)
        .issuer_name(dn)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    base_der = base_cert.public_bytes(serialization.Encoding.DER)
    tbs = base_cert.tbs_certificate_bytes
    patched_tbs = tbs.replace(b"Android Debug XX", b"Android Debug \xff\xfe")
    patched_sig = key.sign(patched_tbs, padding.PKCS1v15(), hashes.SHA256())
    non_utf8_der = base_der.replace(tbs, patched_tbs).replace(base_cert.signature, patched_sig)
    loaded = x509.load_der_x509_certificate(non_utf8_der)
    assert loaded.public_bytes(serialization.Encoding.DER) == non_utf8_der

    unsigned = _build_unsigned_zip("com.example.nonutf8")
    signed = _sign_zip_v2_v3(unsigned, key, non_utf8_der, include_v2=True)
    apk_path = tmp_path / "non_utf8_debug.apk"
    apk_path.write_bytes(signed)
    ver = verify_apk_v2_v3_signature(apk_path)
    assert ver.verified is True
    assert ver.is_debug_cert is True

    # Invalid X.509 version (v10 instead of v3) inside tbsCertificate raises InvalidVersion
    # inside cryptography, which MUST be caught as public_key_mismatch instead of escaping.
    ver_idx = tbs.index(b"\xa0\x03\x02\x01\x02")
    bad_ver_tbs = tbs[: ver_idx + 4] + b"\x09" + tbs[ver_idx + 5 :]
    bad_ver_sig = key.sign(bad_ver_tbs, padding.PKCS1v15(), hashes.SHA256())
    bad_ver_der = base_der.replace(tbs, bad_ver_tbs).replace(base_cert.signature, bad_ver_sig)
    bad_ver_apk = tmp_path / "invalid_x509_ver.apk"
    bad_ver_apk.write_bytes(_sign_zip_v2_v3(unsigned, key, bad_ver_der, include_v2=True))
    ver_bad = verify_apk_v2_v3_signature(bad_ver_apk)
    assert ver_bad.verified is False
    assert ver_bad.reason_code == "public_key_mismatch"


def test_p1_2_multi_signer_v2_standalone_v3_sdk36_pair_caps_and_op_gap_review(
    tmp_path: Path,
) -> None:
    k1, c1, sha1 = _make_key_and_cert(kind="rsa", common_name="Signer One")
    k2, c2, sha2 = _make_key_and_cert(kind="ecdsa", common_name="Signer Two")
    _k3, _c3, sha3 = _make_key_and_cert(kind="rsa", common_name="Other Pin")
    pkg = "com.example.multi.v2"
    unsigned = _build_unsigned_zip(pkg)

    # 1. Valid 2-signer V2 APK verifies both signers and aggregates all_verified_signer_sha256s.
    dual_bytes = _build_custom_v2_apk(
        unsigned,
        [{"key": k1, "cert_der": c1, "algos": [0x0101]}, {"key": k2, "cert_der": c2, "algos": [0x0201]}],
    )
    dual_apk = tmp_path / "dual_v2.apk"
    dual_apk.write_bytes(dual_bytes)
    dual_ver = verify_apk_v2_v3_signature(dual_apk)
    assert dual_ver.verified is True
    assert dual_ver.verified_schemes == ("v2",)
    assert dual_ver.signer_cert_sha256 == sha1
    assert dual_ver.all_verified_signer_sha256s == (sha1, sha2)
    dual_sha = hashlib.sha256(dual_bytes).hexdigest()

    # Baseline pinning BOTH signers grants Layer-1 exemption.
    both_bl = load_trusted_signer_baseline(
        seal_trusted_signer_baseline(
            {
                "schema_version": TRUSTED_BASELINE_SCHEMA,
                "model_scope": MODEL_SCOPE_POLICY,
                "entries": [
                    {
                        "vendor_id": "dual_vendor",
                        "display_name": "Dual Vendor",
                        "package_names": [pkg],
                        "package_prefixes": [],
                        "trusted_cert_sha256s": [sha1, sha2],
                        "verification_status": "verified_signer_pin",
                    }
                ],
            }
        )
    )
    rep_dual = {"package_name": pkg, "meta": {"package_name": pkg, "sample_sha256": dual_sha}, "findings": []}
    d_both = evaluate_sideload_trust(apk_report=rep_dual, sig_verification=dual_ver, baseline=both_bl)
    assert d_both.exempt is True
    assert d_both.matched_baseline_cert_sha256s == tuple(sorted([sha1, sha2]))

    # Partial overlap (only sha1 pinned, sha2 untrusted) denies exemption & flags static review.
    partial_bl = load_trusted_signer_baseline(_pinned_baseline(pkg, sha1))
    d_partial = evaluate_sideload_trust(
        apk_report=rep_dual, sig_verification=dual_ver, baseline=partial_bl
    )
    assert d_partial.exempt is False
    assert d_partial.impersonation_cert_mismatch is False
    assert d_partial.static_cert_review_needed is True
    assert d_partial.static_cert_review_reason == "partial_multi_signer_pin_mismatch"

    # Zero overlap flags impersonation pinned_signer_mismatch.
    none_bl = load_trusted_signer_baseline(_pinned_baseline(pkg, sha3))
    d_none = evaluate_sideload_trust(apk_report=rep_dual, sig_verification=dual_ver, baseline=none_bl)
    assert d_none.exempt is False
    assert d_none.impersonation_cert_mismatch is True
    assert d_none.mismatch_reason == "pinned_signer_mismatch"

    # Tampered 2nd signer signature fails immediately.
    bad_2nd = _build_custom_v2_apk(
        unsigned,
        [
            {"key": k1, "cert_der": c1, "algos": [0x0101]},
            {"key": k2, "cert_der": c2, "algos": [0x0201], "tamper_sig_algo": 0x0201},
        ],
    )
    bad_2nd_apk = tmp_path / "bad_2nd_v2.apk"
    bad_2nd_apk.write_bytes(bad_2nd)
    assert verify_apk_v2_v3_signature(bad_2nd_apk).reason_code == "signature_invalid"

    # V3 still strictly rejects 2 signers.
    dual_v3 = _build_custom_v2_apk(
        unsigned,
        [{"key": k1, "cert_der": c1, "algos": [0x0101]}, {"key": k2, "cert_der": c2, "algos": [0x0201]}],
        scheme_block_id=_APK_SIG_V3_BLOCK_ID,
        is_v3=True,
    )
    dual_v3_apk = tmp_path / "dual_v3.apk"
    dual_v3_apk.write_bytes(dual_v3)
    assert verify_apk_v2_v3_signature(dual_v3_apk).reason_code == "ambiguous_multiple_signers"

    # 2. Standalone V3 with max_sdk=36 (no V3.1, no 0x559F8B02) is accepted; max_sdk=32 rejected.
    v3_36_apk = tmp_path / "v3_sdk36.apk"
    v3_36_apk.write_bytes(
        _sign_zip_v2_v3(unsigned, k1, c1, include_v2=False, include_v3=True, v3_max_sdk=36)
    )
    ver_36 = verify_apk_v2_v3_signature(v3_36_apk)
    assert ver_36.verified is True
    assert ver_36.verified_schemes == ("v3",)

    # 3. 65 unknown sig-block pairs + 256 additional attrs pass; 257 additional attrs fail.
    extra_65 = [(0x10000000 + i, b"x") for i in range(65)]
    pairs65_apk = tmp_path / "pairs65_attrs256.apk"
    pairs65_apk.write_bytes(
        _build_custom_v2_apk(
            unsigned,
            [{"key": k1, "cert_der": c1, "algos": [0x0101], "attr_count": 256}],
            extra_pairs=extra_65,
        )
    )
    assert verify_apk_v2_v3_signature(pairs65_apk).verified is True

    attrs257_apk = tmp_path / "attrs257.apk"
    attrs257_apk.write_bytes(
        _build_custom_v2_apk(
            unsigned,
            [{"key": k1, "cert_der": c1, "algos": [0x0101], "attr_count": 257}],
        )
    )
    assert verify_apk_v2_v3_signature(attrs257_apk).reason_code == "signing_block_budget_exceeded"

    # 4. Operational gap never silences report cues, and surfaces signature_verifier_gap:<reason>.
    gap_sig = ApkSignatureVerification(False, (), None, False, None, sha1, "size_exceeded")
    d_pin_gap_cue = evaluate_sideload_trust(
        apk_report={
            "package_name": pkg,
            "meta": {"package_name": pkg, "sample_sha256": sha1, "sign_sha256": sha2},
            "findings": [],
        },
        sig_verification=gap_sig,
        baseline=partial_bl,
    )
    assert d_pin_gap_cue.static_cert_review_needed is True
    assert d_pin_gap_cue.static_cert_review_reason == "unverified_report_signer_mismatch"

    d_pin_gap_clean = evaluate_sideload_trust(
        apk_report={"package_name": pkg, "meta": {"package_name": pkg, "sample_sha256": sha1}, "findings": []},
        sig_verification=gap_sig,
        baseline=partial_bl,
    )
    assert d_pin_gap_clean.static_cert_review_needed is True
    assert d_pin_gap_clean.static_cert_review_reason == "signature_verifier_gap:size_exceeded"

    d_watch_gap_cue = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.icbc",
            "meta": {"package_name": "com.icbc", "sample_sha256": sha1, "certificates": [{"is_debug": True}]},
            "findings": [{"id": "CERT-DEBUG-0"}],
        },
        sig_verification=gap_sig,
    )
    assert d_watch_gap_cue.static_cert_review_needed is True
    assert d_watch_gap_cue.static_cert_review_reason == "unverified_report_debug_certificate"

    d_watch_gap_clean = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.icbc",
            "meta": {"package_name": "com.icbc", "sample_sha256": sha1},
            "findings": [],
        },
        sig_verification=gap_sig,
    )
    assert d_watch_gap_clean.static_cert_review_needed is True
    assert d_watch_gap_clean.static_cert_review_reason == "signature_verifier_gap:size_exceeded"


def test_p1_3_unsigned_bank_with_stuffed_cert_and_case_squatting(tmp_path: Path) -> None:
    key, cert_der, _cert_sha = _make_key_and_cert(kind="rsa")

    # 1. Unsigned com.icbc with stuffed META-INF/CERT.RSA (cert_count=1, cert_missing=False).
    unsigned_icbc = _build_unsigned_zip("com.icbc", extra_entries={"META-INF/CERT.RSA": cert_der})
    icbc_path = tmp_path / "unsigned_icbc_stuffed.apk"
    icbc_path.write_bytes(unsigned_icbc)
    d_icbc = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.icbc",
            "meta": {
                "package_name": "com.icbc",
                "sample_sha256": hashlib.sha256(unsigned_icbc).hexdigest(),
                "cert_count": 1,
                "certificates": [{"sha256": _cert_sha}],
            },
            "findings": [],
        },
        apk_path=icbc_path,
    )
    assert d_icbc.exempt is False
    assert d_icbc.impersonation_cert_mismatch is True
    assert d_icbc.mismatch_reason == "protected_package_missing_v2_v3_signature"

    # 2. Case-squatted com.tencent.MM (against exact baseline entry com.tencent.mm).
    squat_signed = _sign_zip_v2_v3(_build_unsigned_zip("com.tencent.MM"), key, cert_der)
    squat_apk = tmp_path / "wechat_squat.apk"
    squat_apk.write_bytes(squat_signed)
    d_squat_apk = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.tencent.MM",
            "meta": {
                "package_name": "com.tencent.MM",
                "sample_sha256": hashlib.sha256(squat_signed).hexdigest(),
            },
            "findings": [],
        },
        apk_path=squat_apk,
    )
    assert d_squat_apk.exempt is False
    assert d_squat_apk.impersonation_cert_mismatch is True
    assert d_squat_apk.mismatch_reason == "protected_package_case_squatting"

    # Report-only case squatting triggers static_cert_review_needed and blocks Layer-2 exemption.
    rep_sha = hashlib.sha256(b"squat-report-only").hexdigest()
    receipt = parse_install_source_receipt(
        {
            "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
            "sample_sha256": rep_sha,
            "package_name": "com.tencent.MM",
            "initiating_package_name": "com.huawei.appmarket",
            "installing_package_name": "com.huawei.appmarket",
            "originating_package_name": None,
            "package_source": "PACKAGE_SOURCE_STORE",
            "collector_attestation": "trusted_ondevice_agent",
            "capture_session_id": "sess-squat-001",
            "install_update_time_ms": 1_700_000_000_000,
            "captured_at_ms": 1_700_000_001_000,
        }
    )
    d_squat_rep = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.tencent.MM",
            "meta": {"package_name": "com.tencent.MM", "sample_sha256": rep_sha},
            "install_capture_context": {
                "capture_session_id": "sess-squat-001",
                "install_update_time_ms": 1_700_000_000_000,
                "captured_at_ms": 1_700_000_002_000,
            },
            "findings": [],
        },
        install_source_receipt=receipt,
        allow_install_source_exemption=True,
    )
    assert d_squat_rep.exempt is False
    assert d_squat_rep.impersonation_cert_mismatch is False
    assert d_squat_rep.static_cert_review_needed is True
    assert d_squat_rep.static_cert_review_reason == "protected_package_case_squatting"


def test_p1_4_binary_axml_parser_zip_lfh_parity_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys

    monkeypatch.setitem(sys.modules, "androguard", None)
    monkeypatch.setitem(sys.modules, "androguard.core", None)
    monkeypatch.setitem(sys.modules, "androguard.core.axml", None)

    key, cert_der, _cert_sha = _make_key_and_cert(kind="rsa")

    def _zip_with_manifest(manifest_bytes: bytes) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("AndroidManifest.xml", manifest_bytes)
        return _sign_zip_v2_v3(buf.getvalue(), key, cert_der)

    # 1. Binary AXML (both UTF-8 and UTF-16LE pools) parses cleanly without androguard.
    for is_utf16 in (False, True):
        axml_valid = _build_binary_axml(
            attrs=[(0xFFFFFFFF, "package", "com.example.axml.ok", 0x03, "com.example.axml.ok")],
            utf16=is_utf16,
        )
        p_ok = tmp_path / f"axml_utf16_{is_utf16}.apk"
        p_ok.write_bytes(_zip_with_manifest(axml_valid))
        ver = verify_apk_v2_v3_signature(p_ok)
        assert ver.verified is True
        assert ver.signed_package_name == "com.example.axml.ok"

    # 2. Duplicate package attributes in binary AXML -> ambiguous_manifest_entries.
    axml_dup = _build_binary_axml(
        attrs=[
            (0xFFFFFFFF, "package", "com.example.first", 0x03, "com.example.first"),
            (0xFFFFFFFF, "package", "com.example.second", 0x03, "com.example.second"),
        ]
    )
    p_dup = tmp_path / "axml_dup_pkg.apk"
    p_dup.write_bytes(_zip_with_manifest(axml_dup))
    ver_dup = verify_apk_v2_v3_signature(p_dup)
    assert ver_dup.verified is False
    assert ver_dup.reason_code == "ambiguous_manifest_entries"

    # 3. Disagreeing raw_value and typed_value -> ambiguous_manifest_entries.
    axml_disagree = _build_binary_axml(
        attrs=[(0xFFFFFFFF, "package", "com.example.raw", 0x03, "com.example.typed")]
    )
    p_disagree = tmp_path / "axml_disagree.apk"
    p_disagree.write_bytes(_zip_with_manifest(axml_disagree))
    assert verify_apk_v2_v3_signature(p_disagree).reason_code == "ambiguous_manifest_entries"

    # 4. Missing package in plaintext XML fails closed (never verified=True, signed_package_name=None).
    p_no_pkg = tmp_path / "xml_no_pkg.apk"
    p_no_pkg.write_bytes(_zip_with_manifest(b"<manifest><application/></manifest>"))
    ver_no_pkg = verify_apk_v2_v3_signature(p_no_pkg)
    assert ver_no_pkg.verified is False
    assert ver_no_pkg.reason_code == "manifest_unreadable"

    # 5. Re-signed ZIP where Local File Header crc32 mismatches Central Directory -> invalid_zip_structure.
    base_raw = io.BytesIO()
    with zipfile.ZipFile(base_raw, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b'<manifest package="com.example.lfh"/>')
    zip_bytes = bytearray(base_raw.getvalue())
    assert zip_bytes[:4] == b"PK\x03\x04"
    l_flags = struct.unpack_from("<H", zip_bytes, 6)[0]
    assert (l_flags & 0x08) == 0
    zip_bytes[14] ^= 0xFF
    lfh_apk = tmp_path / "lfh_mismatch.apk"
    lfh_apk.write_bytes(_sign_zip_v2_v3(bytes(zip_bytes), key, cert_der))
    ver_lfh = verify_apk_v2_v3_signature(lfh_apk)
    assert ver_lfh.verified is False
    assert ver_lfh.reason_code == "invalid_zip_structure"


def test_p2_3_manifest_default_xmlns_dual_prefix_mediaprojection_and_pkg_strip() -> None:
    xml = (
        '<manifest xmlns="http://example.com/default" '
        'xmlns:a="http://schemas.android.com/apk/res/android" '
        'xmlns:b="http://schemas.android.com/apk/res/android" '
        'package="  com.alpha.hybrid.loader  ">'
        "<application>"
        '<service a:name=".DualPrefix" a:permission="com.decoy.PERM" '
        'b:permission="android.permission.BIND_VPN_SERVICE" '
        'b:foregroundServiceType="camera | mediaProjection"/>'
        "</application>"
        "</manifest>"
    )
    rep = pipeline.run(
        FakeContext(manifest_xml=xml, package_name="com.alpha.hybrid.loader"),
        AnalysisConfig(online=False),
    )
    assert rep.meta.get("package_name") == "com.alpha.hybrid.loader"
    assert rep.meta.get("service_capabilities") == ["media_projection_service", "vpn_service"]


def test_p2_4_multi_algo_verification_and_verity_precedence(tmp_path: Path) -> None:
    key, cert_der, _cert_sha = _make_key_and_cert(kind="rsa")
    unsigned = _build_unsigned_zip("com.example.p24")

    # 1. Dual algorithms (SHA256 + SHA512): both valid passes; tampering SHA256 sig or digest fails.
    both_ok = _build_custom_v2_apk(unsigned, [{"key": key, "cert_der": cert_der, "algos": [0x0101, 0x0102]}])
    p_ok = tmp_path / "multi_algo_ok.apk"
    p_ok.write_bytes(both_ok)
    assert verify_apk_v2_v3_signature(p_ok).verified is True

    bad_lower_sig = _build_custom_v2_apk(
        unsigned,
        [{"key": key, "cert_der": cert_der, "algos": [0x0101, 0x0102], "tamper_sig_algo": 0x0101}],
    )
    p_bad_sig = tmp_path / "bad_lower_sig.apk"
    p_bad_sig.write_bytes(bad_lower_sig)
    assert verify_apk_v2_v3_signature(p_bad_sig).reason_code == "signature_invalid"

    bad_lower_dig = _build_custom_v2_apk(
        unsigned,
        [{"key": key, "cert_der": cert_der, "algos": [0x0101, 0x0102], "tamper_digest_algo": 0x0101}],
    )
    p_bad_dig = tmp_path / "bad_lower_dig.apk"
    p_bad_dig.write_bytes(bad_lower_dig)
    assert verify_apk_v2_v3_signature(p_bad_dig).reason_code == "content_digest_mismatch"

    # 1b. Equal-tier wire-order algorithms (0x0103 PKCS1-SHA256 + 0x0101 PSS-SHA256):
    #     both must verify, so tampering either invalidates verification.
    equal_tier_ok = _build_custom_v2_apk(
        unsigned, [{"key": key, "cert_der": cert_der, "algos": [0x0103, 0x0101]}]
    )
    p_eq_ok = tmp_path / "equal_tier_ok.apk"
    p_eq_ok.write_bytes(equal_tier_ok)
    assert verify_apk_v2_v3_signature(p_eq_ok).verified is True

    equal_tier_bad_second = _build_custom_v2_apk(
        unsigned,
        [{"key": key, "cert_der": cert_der, "algos": [0x0103, 0x0101], "tamper_sig_algo": 0x0101}],
    )
    p_eq_bad = tmp_path / "equal_tier_bad.apk"
    p_eq_bad.write_bytes(equal_tier_bad_second)
    assert verify_apk_v2_v3_signature(p_eq_bad).reason_code == "signature_invalid"

    # 2. AOSP default Verity + CHUNKED_SHA256 (0x0103 + 0x0421): cryptographically verified!
    #    Tampering with either the 0x0421 Verity digest or 0x0421 signature MUST fail closed.
    verity_tier1 = _build_custom_v2_apk(
        unsigned, [{"key": key, "cert_der": cert_der, "algos": [0x0103, 0x0421]}]
    )
    p_vt1 = tmp_path / "verity_tier1.apk"
    p_vt1.write_bytes(verity_tier1)
    assert verify_apk_v2_v3_signature(p_vt1).verified is True

    verity_bad_digest = _build_custom_v2_apk(
        unsigned,
        [{"key": key, "cert_der": cert_der, "algos": [0x0103, 0x0421], "tamper_digest_algo": 0x0421}],
    )
    p_vbd = tmp_path / "verity_bad_digest.apk"
    p_vbd.write_bytes(verity_bad_digest)
    assert verify_apk_v2_v3_signature(p_vbd).reason_code == "content_digest_mismatch"

    verity_bad_sig = _build_custom_v2_apk(
        unsigned,
        [{"key": key, "cert_der": cert_der, "algos": [0x0103, 0x0421], "tamper_sig_algo": 0x0421}],
    )
    p_vbs = tmp_path / "verity_bad_sig.apk"
    p_vbs.write_bytes(verity_bad_sig)
    assert verify_apk_v2_v3_signature(p_vbs).reason_code == "signature_invalid"

    verity_tier3 = _build_custom_v2_apk(
        unsigned, [{"key": key, "cert_der": cert_der, "algos": [0x0102, 0x0421]}]
    )
    p_vt3 = tmp_path / "verity_tier3.apk"
    p_vt3.write_bytes(verity_tier3)
    assert verify_apk_v2_v3_signature(p_vt3).verified is True


def _build_malformed_country_cert_der(
    private_key: rsa.RSAPrivateKey,
    *,
    common_name: str,
    country: bytes = b"TEST",
) -> bytes:
    """Build a canonical self-signed X.509 v3 DER cert with non-2-byte countryName."""

    def _der_len(n: int) -> bytes:
        if n < 0x80:
            return bytes([n])
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(raw)]) + raw

    def _der_tlv(tag: int, val: bytes) -> bytes:
        return bytes([tag]) + _der_len(len(val)) + val

    def _der_int(n: int) -> bytes:
        raw = n.to_bytes((n.bit_length() + 8) // 8, "big")
        return _der_tlv(0x02, raw)

    pub_spki = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    # OID 2.5.4.6 (countryName) with 4-byte PrintableString + OID 2.5.4.3 (commonName).
    rdn_c = _der_tlv(0x31, _der_tlv(0x30, b"\x06\x03\x55\x04\x06" + _der_tlv(0x13, country)))
    rdn_cn = _der_tlv(
        0x31,
        _der_tlv(0x30, b"\x06\x03\x55\x04\x03" + _der_tlv(0x0C, common_name.encode("utf-8"))),
    )
    name_der = _der_tlv(0x30, rdn_c + rdn_cn)
    # sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL
    sig_alg = _der_tlv(0x30, b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00")
    validity = _der_tlv(
        0x30,
        _der_tlv(0x17, b"250101000000Z") + _der_tlv(0x17, b"350101000000Z"),
    )
    tbs = _der_tlv(
        0x30,
        _der_tlv(0xA0, _der_int(2))
        + _der_int(123456789)
        + sig_alg
        + name_der
        + validity
        + name_der
        + pub_spki,
    )
    sig = private_key.sign(tbs, padding.PKCS1v15(), hashes.SHA256())
    return _der_tlv(0x30, tbs + sig_alg + _der_tlv(0x03, b"\x00" + sig))


def test_malformed_x509_country_length_suppresses_attribute_length_warnings(
    tmp_path: Path,
) -> None:
    import warnings

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    release_der = _build_malformed_country_cert_der(key, common_name="Alpha Release Signer")
    debug_der = _build_malformed_country_cert_der(key, common_name="Android Debug")

    release_cert = x509.load_der_x509_certificate(release_der)
    debug_cert = x509.load_der_x509_certificate(debug_der)
    assert release_cert.public_bytes(serialization.Encoding.DER) == release_der
    assert debug_cert.public_bytes(serialization.Encoding.DER) == debug_der

    # Confirm the fixture triggers cryptography's attribute-length UserWarning when unsuppressed.
    with warnings.catch_warnings(record=True) as raw_warnings:
        warnings.simplefilter("always")
        _ = release_cert.subject
    assert any(
        issubclass(w.category, UserWarning) and "Attribute's length must be" in str(w.message)
        for w in raw_warnings
    )

    unsigned = _build_unsigned_zip("com.example.malformed.country")
    release_apk = tmp_path / "malformed_country_release.apk"
    release_apk.write_bytes(_sign_zip_v2_v3(unsigned, key, release_der, include_v2=True))
    debug_apk = tmp_path / "malformed_country_debug.apk"
    debug_apk.write_bytes(_sign_zip_v2_v3(unsigned, key, debug_der, include_v2=True))

    with warnings.catch_warnings(record=True) as recorded:
        warnings.simplefilter("always")
        assert _asv._is_debug_x509_cert(release_cert, release_der) is False
        assert (
            _asv._classify_test_or_debug_x509_cert(
                release_cert, release_der, hashlib.sha256(release_der).hexdigest()
            )
            is None
        )
        assert _asv._is_debug_x509_cert(debug_cert, debug_der) is True
        assert (
            _asv._classify_test_or_debug_x509_cert(
                debug_cert, debug_der, hashlib.sha256(debug_der).hexdigest()
            )
            == "debug_signer"
        )
        ver_release = verify_apk_v2_v3_signature(release_apk)
        ver_debug = verify_apk_v2_v3_signature(debug_apk)

    attr_warnings = [
        w
        for w in recorded
        if issubclass(w.category, UserWarning) and "Attribute's length must be" in str(w.message)
    ]
    assert attr_warnings == []
    assert ver_release.verified is True
    assert ver_release.is_debug_cert is False
    assert ver_release.test_signer_reason is None
    assert ver_debug.verified is True
    assert ver_debug.is_debug_cert is True
    assert ver_debug.test_signer_reason == "debug_signer"


def test_malformed_x509_warning_suppression_is_thread_safe_and_leak_free() -> None:
    import threading
    import warnings
    from concurrent.futures import ThreadPoolExecutor

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    release_der = _build_malformed_country_cert_der(key, common_name="Alpha Release Signer")
    debug_der = _build_malformed_country_cert_der(key, common_name="Android Debug")
    release_cert = x509.load_der_x509_certificate(release_der)
    debug_cert = x509.load_der_x509_certificate(debug_der)
    release_sha = hashlib.sha256(release_der).hexdigest()
    debug_sha = hashlib.sha256(debug_der).hexdigest()

    worker_count = 8
    barrier = threading.Barrier(worker_count)

    def _worker(_: int) -> None:
        barrier.wait(timeout=10)
        for _ in range(30):
            assert _asv._is_debug_x509_cert(release_cert, release_der) is False
            assert _asv._classify_test_or_debug_x509_cert(release_cert, release_der, release_sha) is None
            assert _asv._is_debug_x509_cert(debug_cert, debug_der) is True
            assert (
                _asv._classify_test_or_debug_x509_cert(debug_cert, debug_der, debug_sha)
                == "debug_signer"
            )

    with warnings.catch_warnings(record=True) as recorded:
        warnings.simplefilter("always")
        filters_before = list(warnings.filters)
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            list(pool.map(_worker, range(worker_count)))
        filters_after = list(warnings.filters)

    assert len(filters_after) == len(filters_before)
    assert filters_after == filters_before
    attr_warnings = [
        w
        for w in recorded
        if issubclass(w.category, UserWarning) and "Attribute's length must be" in str(w.message)
    ]
    assert attr_warnings == []

"""Tests for M1 sideload scope, offline APK v2/v3 verification, and trust gate."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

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
        apk_report={"package_name": "com.example.oa.ec", "meta": {}, "findings": []},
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
        apk_report={"package_name": "com.example.oa.portal", "meta": {"sign_sha256": victim_cert_sha}, "findings": []},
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
        "meta": {"sign_sha256": cert_sha, "schemes": ["v1"]},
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

    # Watch-only bank package with debug cert triggers impersonation_cert_mismatch.
    debug_decision = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.icbc",
            "meta": {"certificates": [{"is_debug": True}]},
            "findings": [{"id": "CERT-DEBUG-0"}],
        },
        baseline=baseline,
    )
    assert debug_decision.exempt is False
    assert debug_decision.impersonation_cert_mismatch is True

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


def test_layer2_install_source_receipt_policy() -> None:
    sample_sha = hashlib.sha256(b"synthetic-apk-bytes").hexdigest()
    report = {
        "package_name": "com.alpha.hybrid.loader",
        "meta": {"package_name": "com.alpha.hybrid.loader", "sample_sha256": sample_sha},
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
        }
    )
    d_mismatch = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.example.oa.portal",
            "meta": {"sample_sha256": other_sha},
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
        }
    )
    d_spoof = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.alpha.hybrid.loader",
            "meta": {"sample_sha256": apk_sha},
            "findings": [],
        },
        install_source_receipt=spoofed_receipt,
        allow_install_source_exemption=True,
    )
    assert d_spoof.exempt is False
    assert d_spoof.channel_class == "browser_or_social_sideload"

    # P1-4: Operational/tool gap (e.g. size_exceeded / v3_rotation_unsupported) never triggers impersonation.
    gap_sig = ApkSignatureVerification(
        False, (), None, False, None, None, "v3_rotation_unsupported"
    )
    d_gap = evaluate_sideload_trust(
        apk_report={"package_name": "com.icbc", "meta": {}, "findings": []},
        sig_verification=gap_sig,
    )
    assert d_gap.exempt is False
    assert d_gap.impersonation_cert_mismatch is False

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
        }
    )
    d_missing_sha = evaluate_sideload_trust(
        apk_report={"package_name": benign_pkg, "meta": {"sample_sha256": None}, "findings": []},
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
            "findings": [{"id": "CERT-SUSPICIOUS-0"}],
        },
        sig_verification=benign_sig,
        install_source_receipt=store_receipt,
        allow_install_source_exemption=True,
    )
    assert d_repack.exempt is False

    # Conflicting top-level package_name vs meta.package_name cannot hide bank watch-only claim.
    d_conflict = evaluate_sideload_trust(
        apk_report={
            "package_name": "com.icbc",
            "meta": {
                "package_name": "com.benign.decoy",
                "sample_sha256": benign_sig.sample_sha256,
            },
            "findings": [{"id": "CERT-DEBUG-0"}],
        },
        sig_verification=benign_sig,
        install_source_receipt=store_receipt,
        allow_install_source_exemption=True,
    )
    assert d_conflict.exempt is False
    assert d_conflict.impersonation_cert_mismatch is True
    assert d_conflict.matched_vendor_id is not None


def _build_por_attr(
    lineage: list[tuple[Any, bytes]],
    *,
    algo_id: int = 0x0101,
) -> bytes:
    """Build AOSP v3/v3.1 ProofOfRotation (0x3BA06F8C) attribute value."""

    def _sign_level(key_obj: Any, data: bytes) -> bytes:
        if algo_id == 0x0101:
            return key_obj.sign(
                data,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        if algo_id == 0x0201:
            return key_obj.sign(data, ec.ECDSA(hashes.SHA256()))
        raise ValueError("unsupported por algo")

    levels = bytearray()
    prev_key = None
    for idx, (key_obj, c_der) in enumerate(lineage):
        parent_algo = 0 if idx == 0 else algo_id
        level_sd = _lp(c_der) + struct.pack("<I", parent_algo)
        sig_bytes = b"" if idx == 0 else _sign_level(prev_key, level_sd)
        lvl = _lp(level_sd) + struct.pack("<II", 0x1F, parent_algo) + _lp(sig_bytes)
        levels += _lp(lvl)
        prev_key = key_obj
    return struct.pack("<I", 1) + _lp(bytes(levels))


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
        por_val = _build_por_attr([(root_k, root_c), (new_key, new_cert_der)], algo_id=algo_id)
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

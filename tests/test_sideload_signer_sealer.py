"""Tests for M5 offline signer extractor and SHA-256 baseline sealer CLI."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import stat
import zipfile
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

from fxapk.cli import app
from fxapk.core import fetch_intake
from fxapk.core.apk_sig_verify import (
    _APK_SIG_V2_BLOCK_ID,
    verify_apk_v2_v3_signature,
    verify_apk_v2_v3_signature_bytes,
)
from fxapk.core.sideload_sealer import (
    SEAL_RECEIPT_SCHEMA,
    run_signer_baseline_sealer,
)
from fxapk.core.sideload_trust import (
    MODEL_SCOPE_POLICY,
    TRUSTED_BASELINE_SCHEMA,
    load_trusted_signer_baseline,
    seal_trusted_signer_baseline,
)
from tests.test_sideload_intake_and_cli import (
    _fake_intake_setup,
    _high_risk_web_report,
    _shell_apk_report,
)
from tests.test_sideload_m1_trust_gate import (
    _build_binary_axml,
    _build_custom_v2_apk,
    _sign_zip_v2_v3,
    _sign_zip_v2_v3_v31_rotated,
)


def _make_custom_cert(
    *,
    kind: str = "rsa",
    common_name: str = "Acme Mobile Release",
    org_name: str = "Acme FinTech Corp",
    ou_name: str | None = "Mobile Engineering",
    locality: str | None = None,
    state_name: str | None = None,
    country: str | None = "CN",
    email: str | None = None,
) -> tuple[Any, bytes, str]:
    if kind == "rsa":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        private_key = ec.generate_private_key(ec.SECP256R1())
    attrs: list[x509.NameAttribute[Any]] = [
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ]
    if org_name:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org_name))
    if ou_name:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou_name))
    if locality:
        attrs.append(x509.NameAttribute(NameOID.LOCALITY_NAME, locality))
    if state_name:
        attrs.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state_name))
    if country:
        attrs.append(x509.NameAttribute(NameOID.COUNTRY_NAME, country))
    if email:
        attrs.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, email))
    dn = x509.Name(attrs)
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(dn)
        .issuer_name(dn)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .sign(private_key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return private_key, der, hashlib.sha256(der).hexdigest()


def _build_unsigned_apk(
    package_name: str,
    *,
    split_name: str | None = None,
    binary_axml: bool = False,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        if binary_axml:
            attrs: list[tuple[int, str, str | None, int, str | None]] = [
                (0xFFFFFFFF, "package", package_name, 0x03, package_name)
            ]
            if split_name is not None:
                attrs.append((0xFFFFFFFF, "split", split_name, 0x03, split_name))
            manifest = _build_binary_axml(attrs=attrs)
        else:
            split_attr = f' split="{split_name}"' if split_name is not None else ""
            manifest = (
                f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                f'package="{package_name}"{split_attr}><application/></manifest>'
            ).encode("utf-8")
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"inert-dex-body" * 8)
    return buf.getvalue()


def _build_container_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_seal_v2_v3_v31_por_verity_and_e2e_exemption_plus_impersonation_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()
    src_dir = tmp_path / "official_refs"
    src_dir.mkdir()

    # 1. V2-only ECDSA release APK
    k_v2, c_v2, sha_v2 = _make_custom_cert(kind="ec", common_name="Alpha Release")
    pkg_v2 = "com.example.alpha.wallet"
    apk_v2_bytes = _sign_zip_v2_v3(
        _build_unsigned_apk(pkg_v2, binary_axml=True),
        k_v2,
        c_v2,
        include_v2=True,
        include_v3=False,
        algo_id=0x0201,
    )
    apk_v2_path = src_dir / "alpha_v2.apk"
    apk_v2_path.write_bytes(apk_v2_bytes)

    # 2. V3.1 rotated RSA -> RSA release APK (with ProofOfRotation)
    k_old, c_old, sha_old = _make_custom_cert(kind="rsa", common_name="Beta Legacy Release")
    k_new, c_new, sha_new = _make_custom_cert(kind="rsa", common_name="Beta Rotated Release")
    pkg_rot = "com.example.beta.bank"
    apk_rot_bytes = _sign_zip_v2_v3_v31_rotated(
        _build_unsigned_apk(pkg_rot, binary_axml=True),
        k_old,
        c_old,
        k_new,
        c_new,
    )
    apk_rot_path = src_dir / "beta_v31_rotated.apk"
    apk_rot_path.write_bytes(apk_rot_bytes)

    # 3. AOSP 4 KiB Verity (0x0103 + 0x0421) RSA release APK
    k_ver, c_ver, sha_ver = _make_custom_cert(kind="rsa", common_name="Gamma Verity Release")
    pkg_ver = "com.example.gamma.pay"
    apk_ver_bytes = _build_custom_v2_apk(
        _build_unsigned_apk(pkg_ver, binary_axml=True),
        [{"key": k_ver, "cert_der": c_ver, "algos": [0x0103, 0x0421]}],
        scheme_block_id=_APK_SIG_V2_BLOCK_ID,
    )
    apk_ver_path = src_dir / "gamma_verity.apk"
    apk_ver_path.write_bytes(apk_ver_bytes)

    baseline_out = tmp_path / "sealed_baseline.json"
    res = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(src_dir),
            "--out",
            str(baseline_out),
        ],
    )
    assert res.exit_code == 0, res.stderr
    receipt = json.loads(res.stdout)
    assert receipt["schema_version"] == SEAL_RECEIPT_SCHEMA
    assert receipt["state"] == "ok"
    assert receipt["output_written"] is True
    assert receipt["discovered_count"] == 3
    assert receipt["accepted_count"] == 3
    assert receipt["rejected_count"] == 0
    assert receipt["new_pinned_entries"] == 3

    loaded = load_trusted_signer_baseline(baseline_out)
    assert loaded.baseline_sha256 == receipt["baseline_sha256"]
    assert loaded.match_package(pkg_v2) is not None
    assert loaded.match_package(pkg_v2).trusted_cert_sha256s == frozenset({sha_v2})  # type: ignore[union-attr]
    # Both old and rotated PoR lineage certificates must be pinned.
    rot_entry = loaded.match_package(pkg_rot)
    assert rot_entry is not None
    assert rot_entry.trusted_cert_sha256s == frozenset({sha_old, sha_new})
    ver_entry = loaded.match_package(pkg_ver)
    assert ver_entry is not None
    assert ver_entry.trusted_cert_sha256s == frozenset({sha_ver})

    # E2E 1: fxapk recognize sideload with sealed baseline triggers Layer-1 exemption.
    web_path = tmp_path / "web_high_risk.json"
    web_path.write_text(
        json.dumps(_high_risk_web_report(host="dl.beta-case.test")), encoding="utf-8"
    )
    apk_rep_path = tmp_path / "beta_report.json"
    apk_rep_path.write_text(
        json.dumps(
            _shell_apk_report(
                sample_sha256=hashlib.sha256(apk_rot_bytes).hexdigest(),
                package_name=pkg_rot,
                api_host="api.beta-case.test",
                debug_cert=False,
            )
        ),
        encoding="utf-8",
    )
    side_out = tmp_path / "sideload_exempt.json"
    res_side = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_rep_path),
            "--apk",
            str(apk_rot_path),
            "--signer-baseline",
            str(baseline_out),
            "--out",
            str(side_out),
        ],
    )
    assert res_side.exit_code == 0, res_side.stderr
    assert "exempt=True" in res_side.stdout
    assert "primary=False" in res_side.stdout
    assert "review=False" in res_side.stdout
    side_doc = json.loads(side_out.read_text(encoding="utf-8"))
    assert side_doc["items"][0]["exemption"]["exemption_basis"] == "verified_apk_signer_baseline"

    # E2E 2: intake-fetch with --sideload-signer-baseline triggers Layer-1 exemption.
    intake_case_dir = tmp_path / "intake_case"
    intake_case_dir.mkdir()
    intake_archive = _fake_intake_setup(
        intake_case_dir,
        monkeypatch,
        package_bytes=apk_ver_bytes,
        web_report_payload=_high_risk_web_report(host="dl.gamma-case.test"),
        apk_report_payload=_shell_apk_report(
            sample_sha256=hashlib.sha256(apk_ver_bytes).hexdigest(),
            package_name=pkg_ver,
            api_host="api.gamma-case.test",
            debug_cert=False,
        ),
    )
    intake_out = tmp_path / "intake_out"
    intake_receipt = fetch_intake.run(
        intake_archive,
        intake_out,
        sideload_signer_baseline=baseline_out,
    )
    assert intake_receipt["state"] == "ok"
    sa_item = intake_receipt["sideload_assessment"]["items"][0]
    assert sa_item["exemption"]["exempt"] is True
    assert sa_item["primary"]["triggered"] is False
    assert sa_item["review"]["triggered"] is False

    # E2E 3: Same package_name re-signed with a stranger key triggers impersonation_cert_mismatch!
    k_stranger, c_stranger, _sha_stranger = _make_custom_cert(
        kind="rsa", common_name="Stranger Re-signer", org_name="Unrelated Co"
    )
    impersonator_bytes = _sign_zip_v2_v3(
        _build_unsigned_apk(pkg_rot, binary_axml=True),
        k_stranger,
        c_stranger,
        include_v2=True,
    )
    impersonator_path = tmp_path / "impersonator.apk"
    impersonator_path.write_bytes(impersonator_bytes)
    impersonator_rep_path = tmp_path / "impersonator_report.json"
    impersonator_rep_path.write_text(
        json.dumps(
            _shell_apk_report(
                sample_sha256=hashlib.sha256(impersonator_bytes).hexdigest(),
                package_name=pkg_rot,
                api_host="api.beta-case.test",
                debug_cert=False,
            )
        ),
        encoding="utf-8",
    )
    imp_out = tmp_path / "sideload_impersonator.json"
    res_imp = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(impersonator_rep_path),
            "--apk",
            str(impersonator_path),
            "--signer-baseline",
            str(baseline_out),
            "--out",
            str(imp_out),
        ],
    )
    assert res_imp.exit_code == 0, res_imp.stderr
    assert "exempt=False" in res_imp.stdout
    imp_doc = json.loads(imp_out.read_text(encoding="utf-8"))
    assert imp_doc["items"][0]["exemption"]["impersonation_cert_mismatch"] is True
    assert imp_doc["items"][0]["exemption"]["mismatch_reason"] == "pinned_signer_mismatch"


def test_p0_rejects_debug_aosp_por_ancestor_and_synthetic_test_signers_by_default(
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    bad_dir = tmp_path / "test_signers_dir"
    bad_dir.mkdir()

    # 1. Android Debug certificate
    k_dbg, c_dbg, _ = _make_custom_cert(
        common_name="Android Debug", org_name="Android", ou_name=None, country="US"
    )
    (bad_dir / "01_debug.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.dbg.one"), k_dbg, c_dbg)
    )

    # 2. AOSP default build/target/product/security DN (testkey / platform)
    k_aosp, c_aosp, _ = _make_custom_cert(
        common_name="Android",
        org_name="Android",
        ou_name="Android",
        locality="Mountain View",
        state_name="California",
        country="US",
        email="android@android.com",
    )
    (bad_dir / "02_aosp_testkey.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.aosp.two"), k_aosp, c_aosp)
    )

    # 3. V3.1 ProofOfRotation rotating FROM Android Debug ancestor TO a clean commercial leaf!
    k_clean, c_clean, _ = _make_custom_cert(
        kind="rsa", common_name="Clean Commercial Leaf", org_name="Clean Vendor Ltd"
    )
    (bad_dir / "03_por_debug_ancestor.apk").write_bytes(
        _sign_zip_v2_v3_v31_rotated(
            _build_unsigned_apk("com.example.por.three"), k_dbg, c_dbg, k_clean, c_clean
        )
    )

    # 4. Synthetic test-only fixture certificate ("Wave Zero Test Only") & apktool repack cert
    k_w0, c_w0, _ = _make_custom_cert(
        common_name="Wave Zero Test Only", org_name="", ou_name=None, country=None
    )
    (bad_dir / "04_wave0_test.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.wave0.four"), k_w0, c_w0)
    )
    k_apktool, c_apktool, _ = _make_custom_cert(
        common_name="Apktool Repack Signer", org_name="Repackage", ou_name=None
    )
    (bad_dir / "05_apktool.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.repack.five"), k_apktool, c_apktool)
    )

    out_blocked = tmp_path / "blocked.json"
    res_block = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(bad_dir),
            "--out",
            str(out_blocked),
        ],
    )
    assert res_block.exit_code == 6
    assert not out_blocked.exists()
    rec_block = json.loads(res_block.stdout)
    assert rec_block["state"] == "failed"
    assert rec_block["output_written"] is False
    assert rec_block["accepted_count"] == 0
    assert rec_block["rejected_count"] == 5
    assert rec_block["rejected_by_reason"] == {
        "aosp_test_signer_rejected": 1,
        "debug_signer_rejected": 2,
        "test_signer_rejected": 2,
    }

    # Explicit --allow-test-signers prints warning to stderr and seals all 5 for local fixture use.
    out_allowed = tmp_path / "allowed_test.json"
    res_allow = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(bad_dir),
            "--out",
            str(out_allowed),
            "--allow-test-signers",
        ],
    )
    assert res_allow.exit_code == 0, res_allow.stderr
    assert "warning: allow_test_signers_enabled" in res_allow.stderr
    assert out_allowed.is_file()
    rec_allow = json.loads(res_allow.stdout)
    assert rec_allow["accepted_count"] == 5
    assert rec_allow["test_signers_accepted"] == 5
    assert rec_allow["allow_test_signers"] is True
    assert len(load_trusted_signer_baseline(out_allowed).entries) == 5


def test_container_apks_xapk_verification_and_chimera_rejections(tmp_path: Path) -> None:
    runner = CliRunner()
    k1, c1, sha1 = _make_custom_cert(kind="rsa", common_name="Bundle Vendor One")
    k2, c2, sha2 = _make_custom_cert(kind="ec", common_name="Bundle Vendor Two")
    k_evil, c_evil, _ = _make_custom_cert(kind="rsa", common_name="Rogue Split Signer")

    # 1. Valid bundletool .apks (splits/base-master.apk + splits/base-arm64_v8a.apk + toc.pb)
    pkg1 = "com.example.bundle.apks"
    base1 = _sign_zip_v2_v3(_build_unsigned_apk(pkg1, binary_axml=True), k1, c1)
    split1 = _sign_zip_v2_v3(
        _build_unsigned_apk(pkg1, split_name="config.arm64_v8a", binary_axml=True), k1, c1
    )
    assert verify_apk_v2_v3_signature_bytes(base1).signed_split_name is None
    assert verify_apk_v2_v3_signature_bytes(split1).signed_split_name == "config.arm64_v8a"

    valid_dir = tmp_path / "valid_containers"
    valid_dir.mkdir()
    (valid_dir / "app1.apks").write_bytes(
        _build_container_zip(
            {
                "toc.pb": b"\x08\x01",
                "splits/base-master.apk": base1,
                "splits/base-arm64_v8a.apk": split1,
            }
        )
    )

    # 2. Valid .xapk (base.apk + config.en.apk + manifest.json)
    pkg2 = "com.example.bundle.xapk"
    base2 = _sign_zip_v2_v3(_build_unsigned_apk(pkg2, binary_axml=True), k2, c2, algo_id=0x0201)
    split2 = _sign_zip_v2_v3(
        _build_unsigned_apk(pkg2, split_name="config.en", binary_axml=True), k2, c2, algo_id=0x0201
    )
    (valid_dir / "app2.xapk").write_bytes(
        _build_container_zip(
            {
                "manifest.json": json.dumps({"package_name": pkg2}).encode("utf-8"),
                "base.apk": base2,
                "config.en.apk": split2,
            }
        )
    )

    out_ok = tmp_path / "containers_ok.json"
    res_ok = runner.invoke(
        app,
        ["recognize", "seal-signer-baseline", "--input", str(valid_dir), "--out", str(out_ok)],
    )
    assert res_ok.exit_code == 0, res_ok.stderr
    rec_ok = json.loads(res_ok.stdout)
    assert rec_ok["container_inputs"] == 2
    assert rec_ok["accepted_count"] == 2
    loaded = load_trusted_signer_baseline(out_ok)
    assert loaded.match_package(pkg1).trusted_cert_sha256s == frozenset({sha1})  # type: ignore[union-attr]
    assert loaded.match_package(pkg2).trusted_cert_sha256s == frozenset({sha2})  # type: ignore[union-attr]

    # 3. Chimera container: rogue split signed with different key -> container_member_signer_mismatch.
    rogue_split = _sign_zip_v2_v3(
        _build_unsigned_apk(pkg1, split_name="config.en", binary_axml=True), k_evil, c_evil
    )
    chimera_signer = tmp_path / "chimera_signer.apks"
    chimera_signer.write_bytes(
        _build_container_zip({"splits/base-master.apk": base1, "splits/base-en.apk": rogue_split})
    )
    res_cs = run_signer_baseline_sealer([chimera_signer])
    assert res_cs.rejected_by_reason == {"container_member_signer_mismatch": 1}

    # 4. Chimera container: split declares different package -> container_member_package_mismatch.
    other_pkg_split = _sign_zip_v2_v3(
        _build_unsigned_apk("com.example.other.pkg", split_name="config.en", binary_axml=True),
        k1,
        c1,
    )
    chimera_pkg = tmp_path / "chimera_pkg.xapk"
    chimera_pkg.write_bytes(
        _build_container_zip({"base.apk": base1, "config.en.apk": other_pkg_split})
    )
    res_cp = run_signer_baseline_sealer([chimera_pkg])
    assert res_cp.rejected_by_reason == {"container_member_package_mismatch": 1}

    # 5. Split-only container lacking base APK -> container_missing_base_apk.
    split_only = tmp_path / "split_only.apks"
    split_only.write_bytes(_build_container_zip({"splits/base-arm64_v8a.apk": split1}))
    res_so = run_signer_baseline_sealer([split_only])
    assert res_so.rejected_by_reason == {"container_missing_base_apk": 1}

    # 6. Duplicate split ID -> container_duplicate_split_id.
    dup_split = tmp_path / "dup_split.apks"
    dup_split.write_bytes(
        _build_container_zip(
            {
                "splits/base-master.apk": base1,
                "splits/s1.apk": split1,
                "splits/s2.apk": split1,
            }
        )
    )
    res_ds = run_signer_baseline_sealer([dup_split])
    assert res_ds.rejected_by_reason == {"container_duplicate_split_id": 1}

    # 7. Standalone split APK rejected outside a bundle.
    standalone_split = tmp_path / "config.arm64_v8a.apk"
    standalone_split.write_bytes(split1)
    res_ss = run_signer_baseline_sealer([standalone_split])
    assert res_ss.rejected_by_reason == {"standalone_split_apk_unsupported": 1}

    # 8. Oversized container rejected cleanly by max_container_bytes budget.
    res_big = run_signer_baseline_sealer([valid_dir / "app1.apks"], max_container_bytes=512)
    assert res_big.rejected_by_reason == {"size_exceeded": 1}

    # 9. Loose split directory (base.apk + matching config split) accepted; chimera/dup split taints whole group.
    loose_ok_dir = tmp_path / "loose_split_ok"
    loose_ok_dir.mkdir()
    (loose_ok_dir / "base.apk").write_bytes(base1)
    (loose_ok_dir / "config.arm64_v8a.apk").write_bytes(split1)
    res_loose_ok = run_signer_baseline_sealer([loose_ok_dir])
    assert res_loose_ok.state == "ok"
    assert res_loose_ok.accepted_count == 2
    assert res_loose_ok.rejected_count == 0

    loose_chimera_dir = tmp_path / "loose_split_chimera"
    loose_chimera_dir.mkdir()
    (loose_chimera_dir / "base.apk").write_bytes(base1)
    (loose_chimera_dir / "config.en.apk").write_bytes(rogue_split)
    res_loose_chimera = run_signer_baseline_sealer([loose_chimera_dir])
    assert res_loose_chimera.accepted_count == 0
    assert res_loose_chimera.rejected_by_reason == {"sibling_split_signer_mismatch": 2}

    loose_dup_dir = tmp_path / "loose_split_dup"
    loose_dup_dir.mkdir()
    (loose_dup_dir / "base.apk").write_bytes(base1)
    (loose_dup_dir / "s1.apk").write_bytes(split1)
    (loose_dup_dir / "s2.apk").write_bytes(split1)
    res_loose_dup = run_signer_baseline_sealer([loose_dup_dir])
    assert res_loose_dup.accepted_count == 0
    assert res_loose_dup.rejected_by_reason == {"duplicate_sibling_split_id": 3}


def test_zero_leak_idempotence_and_non_package_sibling_files(tmp_path: Path) -> None:
    runner = CliRunner()
    k1, c1, _ = _make_custom_cert(kind="rsa", common_name="Vendor Idem One")
    k2, c2, _ = _make_custom_cert(kind="ec", common_name="Vendor Idem Two")
    b1 = _sign_zip_v2_v3(_build_unsigned_apk("com.example.idem.first"), k1, c1)
    b2 = _sign_zip_v2_v3(_build_unsigned_apk("com.example.idem.second"), k2, c2, algo_id=0x0201)

    dir_a = tmp_path / "sentinel_secret_folder_991"
    dir_a.mkdir()
    (dir_a / "sentinel_case_file_882.apk").write_bytes(b1)
    (dir_a / "sentinel_case_file_883.apk").write_bytes(b2)
    (dir_a / "receipt.json").write_text('{"note":"non-package"}', encoding="utf-8")
    (dir_a / "README.txt").write_text("sibling note", encoding="utf-8")

    # Second directory with reversed names and nested subfolder to test order-independence.
    dir_b = tmp_path / "other_order_dir"
    (dir_b / "sub").mkdir(parents=True)
    (dir_b / "sub" / "aaa_second.apk").write_bytes(b2)
    (dir_b / "zzz_first.apk").write_bytes(b1)

    out_a = tmp_path / "out_a.json"
    out_b = tmp_path / "out_b.json"
    res_a = runner.invoke(
        app, ["recognize", "seal-signer-baseline", "--input", str(dir_a), "--out", str(out_a)]
    )
    res_b = runner.invoke(
        app, ["recognize", "seal-signer-baseline", "--input", str(dir_b), "--out", str(out_b)]
    )
    assert res_a.exit_code == 0, res_a.stderr
    assert res_b.exit_code == 0, res_b.stderr

    # Byte-for-byte identical canonical output regardless of paths/filenames/order.
    bytes_a = out_a.read_bytes()
    bytes_b = out_b.read_bytes()
    assert bytes_a == bytes_b

    rec_a = json.loads(res_a.stdout)
    assert rec_a["ignored_non_package_files"] == 2
    assert rec_a["rejected_count"] == 0
    assert rec_a["baseline_sha256"] == json.loads(res_b.stdout)["baseline_sha256"]

    combined_leak_surface = (
        res_a.stdout + res_a.stderr + bytes_a.decode("utf-8")
    )
    assert "sentinel_secret_folder_991" not in combined_leak_surface
    assert "sentinel_case_file_882" not in combined_leak_surface
    assert "sentinel_case_file_883" not in combined_leak_surface


def test_merge_baseline_watch_promotion_por_continuity_and_conflict_guard(
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    k_v1, c_v1, sha_v1 = _make_custom_cert(kind="rsa", common_name="Bank Signer V1")
    k_v2, c_v2, sha_v2 = _make_custom_cert(kind="rsa", common_name="Bank Signer V2")
    k_stranger, c_stranger, sha_stranger = _make_custom_cert(
        kind="rsa", common_name="Unlinked Stranger"
    )

    watch_baseline_bytes = seal_trusted_signer_baseline(
        {
            "schema_version": TRUSTED_BASELINE_SCHEMA,
            "model_scope": MODEL_SCOPE_POLICY,
            "entries": [
                {
                    "vendor_id": "bank_demo",
                    "display_name": "Demo Bank",
                    "package_names": ["com.example.bankdemo"],
                    "package_prefixes": [],
                    "trusted_cert_sha256s": [],
                    "verification_status": "package_claim_watch_only",
                },
                {
                    "vendor_id": "bank_other",
                    "display_name": "Other Bank",
                    "package_names": ["com.example.bankother"],
                    "package_prefixes": [],
                    "trusted_cert_sha256s": [],
                    "verification_status": "package_claim_watch_only",
                },
            ],
        }
    )
    watch_path = tmp_path / "watch_baseline.json"
    watch_path.write_bytes(watch_baseline_bytes)

    # 1. Promote watch-only entry to verified_signer_pin via --merge-baseline.
    apk_v1 = tmp_path / "bank_v1.apk"
    apk_v1.write_bytes(_sign_zip_v2_v3(_build_unsigned_apk("com.example.bankdemo"), k_v1, c_v1))
    merged_v1 = tmp_path / "merged_v1.json"
    res1 = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(apk_v1),
            "--merge-baseline",
            str(watch_path),
            "--out",
            str(merged_v1),
        ],
    )
    assert res1.exit_code == 0, res1.stderr
    rec1 = json.loads(res1.stdout)
    assert rec1["promoted_watch_entries"] == 1
    assert rec1["entries_total"] == 2
    bl1 = load_trusted_signer_baseline(merged_v1)
    assert bl1.match_package("com.example.bankdemo").verification_status == "verified_signer_pin"  # type: ignore[union-attr]
    assert bl1.match_package("com.example.bankdemo").trusted_cert_sha256s == frozenset({sha_v1})  # type: ignore[union-attr]
    assert bl1.match_package("com.example.bankother").verification_status == "package_claim_watch_only"  # type: ignore[union-attr]

    # 2. Rotated V3.1 PoR APK ({sha_v1, sha_v2}) merges cleanly into {sha_v1} without flag.
    apk_rot = tmp_path / "bank_v2_rot.apk"
    apk_rot.write_bytes(
        _sign_zip_v2_v3_v31_rotated(
            _build_unsigned_apk("com.example.bankdemo"), k_v1, c_v1, k_v2, c_v2
        )
    )
    merged_v2 = tmp_path / "merged_v2.json"
    res2 = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(apk_rot),
            "--merge-baseline",
            str(merged_v1),
            "--out",
            str(merged_v2),
        ],
    )
    assert res2.exit_code == 0, res2.stderr
    rec2 = json.loads(res2.stdout)
    assert rec2["updated_pinned_entries"] == 1
    assert rec2["multi_signer_merges"] == 0
    assert load_trusted_signer_baseline(merged_v2).match_package("com.example.bankdemo").trusted_cert_sha256s == frozenset({sha_v1, sha_v2})  # type: ignore[union-attr]

    # 3. Unlinked stranger cert against pinned entry MUST block by default.
    apk_stranger = tmp_path / "bank_stranger.apk"
    apk_stranger.write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.bankdemo"), k_stranger, c_stranger)
    )
    out_conflict = tmp_path / "conflict.json"
    res_conf = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(apk_stranger),
            "--merge-baseline",
            str(merged_v2),
            "--out",
            str(out_conflict),
        ],
    )
    assert res_conf.exit_code == 6
    assert not out_conflict.exists()
    assert json.loads(res_conf.stdout)["rejected_by_reason"] == {
        "unlinked_multi_signer_conflict": 1
    }

    # Explicit --allow-multi-signer-merge allows merging the disjoint signer.
    out_multi_ok = tmp_path / "multi_ok.json"
    res_multi = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(apk_stranger),
            "--merge-baseline",
            str(merged_v2),
            "--allow-multi-signer-merge",
            "--out",
            str(out_multi_ok),
        ],
    )
    assert res_multi.exit_code == 0, res_multi.stderr
    assert json.loads(res_multi.stdout)["multi_signer_merges"] == 1
    assert load_trusted_signer_baseline(out_multi_ok).match_package(
        "com.example.bankdemo"
    ).trusted_cert_sha256s == frozenset({sha_v1, sha_v2, sha_stranger})  # type: ignore[union-attr]

    # 4. Intra-directory conflict (no existing anchor): BOTH conflicting samples rejected!
    clash_dir = tmp_path / "clash_dir"
    clash_dir.mkdir()
    (clash_dir / "01_a.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.clash"), k_v1, c_v1)
    )
    (clash_dir / "02_b.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.clash"), k_stranger, c_stranger)
    )
    res_clash = run_signer_baseline_sealer([clash_dir])
    assert res_clash.accepted_count == 0
    assert res_clash.rejected_by_reason == {"unlinked_multi_signer_conflict": 2}
    assert res_clash.sealed_bytes is None

    # 5. Case-squatting conflict rejected cleanly.
    case_dir = tmp_path / "case_dir"
    case_dir.mkdir()
    (case_dir / "a.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.CaseApp"), k_v1, c_v1)
    )
    (case_dir / "b.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.caseapp"), k_v1, c_v1)
    )
    res_case = run_signer_baseline_sealer([case_dir])
    assert res_case.accepted_count == 0
    assert res_case.rejected_by_reason == {"package_case_conflict": 2}

    # 6. Tampered --merge-baseline fails closed with exit 2.
    tampered_bl = tmp_path / "tampered_bl.json"
    tampered_bl.write_bytes(watch_baseline_bytes.replace(b"Demo Bank", b"Evil Bank"))
    res_tamp = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(apk_v1),
            "--merge-baseline",
            str(tampered_bl),
            "--out",
            str(tmp_path / "never.json"),
        ],
    )
    assert res_tamp.exit_code == 2
    assert "merge_baseline_invalid:baseline_hash_mismatch" in res_tamp.stderr


def test_strict_vs_allow_partial_and_ntfs_reparse_point_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()
    k1, c1, sha1 = _make_custom_cert(kind="rsa", common_name="Partial Vendor")
    mixed = tmp_path / "mixed"
    mixed.mkdir()
    good_bytes = _sign_zip_v2_v3(_build_unsigned_apk("com.example.mixed.ok"), k1, c1)
    (mixed / "good.apk").write_bytes(good_bytes)
    bad_bytes = bytearray(good_bytes)
    bad_bytes[40] ^= 0xFF
    (mixed / "tampered.apk").write_bytes(bytes(bad_bytes))

    # 1. Default --strict refuses output and exits 6.
    out_strict = tmp_path / "strict_out.json"
    res_strict = runner.invoke(
        app, ["recognize", "seal-signer-baseline", "--input", str(mixed), "--out", str(out_strict)]
    )
    assert res_strict.exit_code == 6
    assert not out_strict.exists()
    assert json.loads(res_strict.stdout)["rejected_by_reason"] == {"content_digest_mismatch": 1}

    # 2. Explicit --allow-partial seals valid subset and exits 5.
    out_partial = tmp_path / "partial_out.json"
    res_partial = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(mixed),
            "--out",
            str(out_partial),
            "--allow-partial",
        ],
    )
    assert res_partial.exit_code == 5
    assert "warning: partial_baseline_sealed" in res_partial.stderr
    assert out_partial.is_file()
    rec_p = json.loads(res_partial.stdout)
    assert rec_p["state"] == "partial"
    assert rec_p["accepted_count"] == 1
    assert rec_p["rejected_count"] == 1
    assert load_trusted_signer_baseline(out_partial).match_package(
        "com.example.mixed.ok"
    ).trusted_cert_sha256s == frozenset({sha1})  # type: ignore[union-attr]

    # 3. Create-only --out rejects existing file (exit 2).
    res_exists = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(mixed / "good.apk"),
            "--out",
            str(out_partial),
        ],
    )
    assert res_exists.exit_code == 2
    assert res_exists.stderr.strip() == "error: output_exists"

    # 4. Windows NTFS reparse-point (0x400) ancestor / target rejection on --input, --out, and verify_apk_v2_v3_signature.
    orig_lstat = Path.lstat
    junction_dir = tmp_path / "ntfs_junction_parent"
    junction_dir.mkdir()
    inside_apk = junction_dir / "inside.apk"
    inside_apk.write_bytes(good_bytes)

    class _FakeReparseStat:
        def __init__(self, real_st: os.stat_result) -> None:
            self._real = real_st
            self.st_mode = real_st.st_mode
            self.st_size = real_st.st_size
            self.st_ino = real_st.st_ino
            self.st_dev = real_st.st_dev
            self.st_file_attributes = getattr(real_st, "st_file_attributes", 0) | 0x400

    def _fake_lstat(self: Path, *args: Any, **kwargs: Any) -> Any:
        real = orig_lstat(self, *args, **kwargs)
        if os.path.abspath(self) == os.path.abspath(junction_dir):
            return _FakeReparseStat(real)
        return real

    monkeypatch.setattr(Path, "lstat", _fake_lstat)

    # verify_apk_v2_v3_signature directly rejects APK under NTFS junction ancestor.
    ver_junc = verify_apk_v2_v3_signature(inside_apk)
    assert ver_junc.verified is False
    assert ver_junc.reason_code == "file_unreadable"

    # CLI --input under NTFS junction rejected with input_unsafe_symlink (exit 2).
    res_in_junc = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(inside_apk),
            "--out",
            str(tmp_path / "junc_out.json"),
        ],
    )
    assert res_in_junc.exit_code == 2
    assert res_in_junc.stderr.strip() == "error: input_unsafe_symlink"

    # CLI --out under NTFS junction rejected with output_unsafe_symlink (exit 2).
    res_out_junc = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(mixed / "good.apk"),
            "--out",
            str(junction_dir / "escaped.json"),
        ],
    )
    assert res_out_junc.exit_code == 2
    assert res_out_junc.stderr.strip() == "error: output_unsafe_symlink"

    # Child reparse point inside scanned directory rejected cleanly as unsafe_symlink_or_reparse.
    monkeypatch.undo()
    reparse_parent = tmp_path / "scan_with_child_reparse"
    reparse_parent.mkdir()
    (reparse_parent / "good.apk").write_bytes(good_bytes)
    (reparse_parent / "evil_child.apk").write_bytes(good_bytes)

    orig_scandir = os.scandir

    class _FakeEntry:
        def __init__(self, real_entry: os.DirEntry[str]) -> None:
            self._real = real_entry
            self.name = real_entry.name
            self.path = real_entry.path

        def stat(self, *, follow_symlinks: bool = True) -> Any:
            real_st = self._real.stat(follow_symlinks=follow_symlinks)
            if self.name == "evil_child.apk":
                return _FakeReparseStat(real_st)
            return real_st

    class _FakeScandirCtx:
        def __init__(self, target: Any) -> None:
            self._ctx = orig_scandir(target)

        def __enter__(self) -> list[_FakeEntry]:
            return [_FakeEntry(e) for e in self._ctx.__enter__()]

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._ctx.__exit__(exc_type, exc, tb)

    monkeypatch.setattr(os, "scandir", lambda p: _FakeScandirCtx(p))
    res_child_junc = run_signer_baseline_sealer([reparse_parent])
    assert res_child_junc.accepted_count == 1
    assert res_child_junc.rejected_by_reason == {"unsafe_symlink_or_reparse": 1}
    assert res_child_junc.state == "failed"
    assert stat.S_ISREG(orig_lstat(reparse_parent / "good.apk").st_mode)


def test_redteam_m5_p0_v2_grafting_prefix_merge_and_malformed_dn_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cryptography.hazmat.primitives.asymmetric import padding

    runner = CliRunner()
    k1, c1, sha1 = _make_custom_cert(kind="rsa", common_name="Legit Vendor One")
    k_evil, c_evil, _sha_evil = _make_custom_cert(kind="ec", common_name="Grafted Attacker")

    # P0-1: V2-only dual-signer grafted APK MUST be rejected fresh, in --merge-baseline, and in containers.
    pkg_v2 = "com.example.graft.target"
    unsigned_v2 = _build_unsigned_apk(pkg_v2, binary_axml=True)
    grafted_bytes = _build_custom_v2_apk(
        unsigned_v2,
        [
            {"key": k1, "cert_der": c1, "algos": [0x0101]},
            {"key": k_evil, "cert_der": c_evil, "algos": [0x0201]},
        ],
        scheme_block_id=_APK_SIG_V2_BLOCK_ID,
    )
    grafted_apk = tmp_path / "grafted_v2.apk"
    grafted_apk.write_bytes(grafted_bytes)
    assert verify_apk_v2_v3_signature(grafted_apk).verified is True

    res_graft_fresh = run_signer_baseline_sealer([grafted_apk])
    assert res_graft_fresh.accepted_count == 0
    assert res_graft_fresh.rejected_by_reason == {"v2_multi_signer_unsupported": 1}

    existing_bl = load_trusted_signer_baseline(
        seal_trusted_signer_baseline(
            {
                "schema_version": TRUSTED_BASELINE_SCHEMA,
                "model_scope": MODEL_SCOPE_POLICY,
                "entries": [
                    {
                        "vendor_id": "legit_v2_vendor",
                        "display_name": "Legit V2 Vendor",
                        "package_names": [pkg_v2],
                        "package_prefixes": [],
                        "trusted_cert_sha256s": [sha1],
                        "verification_status": "verified_signer_pin",
                    }
                ],
            }
        )
    )
    res_graft_merge = run_signer_baseline_sealer([grafted_apk], merge_baseline=existing_bl)
    assert res_graft_merge.accepted_count == 0
    assert res_graft_merge.rejected_by_reason == {"v2_multi_signer_unsupported": 1}

    grafted_apks = tmp_path / "grafted.apks"
    grafted_apks.write_bytes(_build_container_zip({"splits/base-master.apk": grafted_bytes}))
    res_graft_cont = run_signer_baseline_sealer([grafted_apks])
    assert res_graft_cont.rejected_by_reason == {
        "container_member_v2_multi_signer_unsupported": 1
    }

    # P0-2: Shipped trusted_signer_baseline.v1.json blocks com.bankcomm.bankcomm case-squat
    # and blocks prefix-only merge (e.g. com.icbc.randomsub), while exact com.icbc promotes cleanly.
    shipped_bl = load_trusted_signer_baseline()
    squat_apk = tmp_path / "bankcomm_squat.apk"
    squat_apk.write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.bankcomm.bankcomm"), k1, c1)
    )
    res_squat = run_signer_baseline_sealer([squat_apk], merge_baseline=shipped_bl)
    assert res_squat.accepted_count == 0
    assert res_squat.rejected_by_reason == {"package_case_conflict": 1}

    prefix_sub_apk = tmp_path / "icbc_sub.apk"
    prefix_sub_apk.write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.icbc.randomsub"), k1, c1)
    )
    res_pfx = run_signer_baseline_sealer([prefix_sub_apk], merge_baseline=shipped_bl)
    assert res_pfx.accepted_count == 0
    assert res_pfx.rejected_by_reason == {"prefix_entry_merge_unsupported": 1}

    exact_bank_apk = tmp_path / "icbc_exact.apk"
    exact_bank_apk.write_bytes(_sign_zip_v2_v3(_build_unsigned_apk("com.icbc"), k1, c1))
    res_exact = run_signer_baseline_sealer([exact_bank_apk], merge_baseline=shipped_bl)
    assert res_exact.state == "ok"
    assert res_exact.promoted_watch_entries == 1
    assert res_exact.sealed_bytes is not None
    assert load_trusted_signer_baseline(res_exact.sealed_bytes).match_package(
        "com.icbc"
    ).trusted_cert_sha256s == frozenset({sha1})  # type: ignore[union-attr]

    # P0-3: Non-UTF-8 DN on a non-debug cert MUST NOT crash; BMPString Debug cert + bad RDN caught.
    now = dt.datetime.now(dt.timezone.utc)
    dn_clean_bad = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "Acme Corp XX"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Acme Holdings"),
        ]
    )
    base_cert = (
        x509.CertificateBuilder()
        .subject_name(dn_clean_bad)
        .issuer_name(dn_clean_bad)
        .public_key(k1.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .sign(k1, hashes.SHA256())
    )
    base_der = base_cert.public_bytes(serialization.Encoding.DER)
    tbs = base_cert.tbs_certificate_bytes
    patched_tbs = tbs.replace(b"Acme Corp XX", b"Acme Corp \xff\xfe")
    patched_sig = k1.sign(patched_tbs, padding.PKCS1v15(), hashes.SHA256())
    non_utf8_clean_der = base_der.replace(tbs, patched_tbs).replace(base_cert.signature, patched_sig)
    non_utf8_apk = tmp_path / "non_utf8_clean.apk"
    non_utf8_apk.write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.nonutf8.clean"), k1, non_utf8_clean_der)
    )
    ver_non_utf8 = verify_apk_v2_v3_signature(non_utf8_apk)
    assert ver_non_utf8.verified is True
    assert ver_non_utf8.is_debug_cert is False
    assert ver_non_utf8.test_signer_reason is None

    # BMPString-style UTF-16BE "Android Debug" payload embedded alongside malformed non-UTF-8 RDN.
    dn_bmp_marker = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "MarkerField000000000000000"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "BadUtf8 XX"),
        ]
    )
    bmp_base = (
        x509.CertificateBuilder()
        .subject_name(dn_bmp_marker)
        .issuer_name(dn_bmp_marker)
        .public_key(k1.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .sign(k1, hashes.SHA256())
    )
    bmp_base_der = bmp_base.public_bytes(serialization.Encoding.DER)
    bmp_tbs = bmp_base.tbs_certificate_bytes
    bmp_payload = "Android Debug".encode("utf-16-be")
    assert len(bmp_payload) == len(b"MarkerField000000000000000")
    bmp_patched_tbs = bmp_tbs.replace(b"MarkerField000000000000000", bmp_payload).replace(
        b"BadUtf8 XX", b"BadUtf8 \xff\xfe"
    )
    bmp_sig = k1.sign(bmp_patched_tbs, padding.PKCS1v15(), hashes.SHA256())
    bmp_der = bmp_base_der.replace(bmp_tbs, bmp_patched_tbs).replace(bmp_base.signature, bmp_sig)
    bmp_apk = tmp_path / "bmp_debug.apk"
    bmp_apk.write_bytes(_sign_zip_v2_v3(_build_unsigned_apk("com.example.bmp.dbg"), k1, bmp_der))
    ver_bmp = verify_apk_v2_v3_signature(bmp_apk)
    assert ver_bmp.verified is True
    assert ver_bmp.is_debug_cert is True
    assert ver_bmp.test_signer_reason == "debug_signer"
    assert run_signer_baseline_sealer([bmp_apk]).rejected_by_reason == {"debug_signer_rejected": 1}

    # P1-1: Corrupted DEFLATE stream inside .apks maps cleanly to container_archive_invalid.
    corrupt_apks = tmp_path / "corrupt_deflate.apks"
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("splits/base-master.apk", b"A" * 2048)
    raw_z = bytearray(zbuf.getvalue())
    # Corrupt compressed DEFLATE payload bytes right after local header.
    l_name_len = int.from_bytes(raw_z[26:28], "little")
    l_extra_len = int.from_bytes(raw_z[28:30], "little")
    data_off = 30 + l_name_len + l_extra_len
    raw_z[data_off : data_off + 8] = b"\xff\xff\xff\xff\xff\xff\xff\xff"
    corrupt_apks.write_bytes(bytes(raw_z))
    res_corrupt = run_signer_baseline_sealer([corrupt_apks])
    assert res_corrupt.accepted_count == 0
    assert res_corrupt.rejected_by_reason == {"container_archive_invalid": 1}

    # P1-2: Official Google (CN=Android, OU=Android, O=Google Inc.) & enterprise OU=Android/Unknown
    # pass without --allow-test-signers, while Android_Debug / Android  Debug / aosp_testkey fail.
    legit_dir = tmp_path / "legit_android_ou"
    legit_dir.mkdir()
    k_g, c_g, _ = _make_custom_cert(
        common_name="Android",
        org_name="Google Inc.",
        ou_name="Android",
        locality="Mountain View",
        state_name="California",
        country="US",
    )
    k_ent, c_ent, _ = _make_custom_cert(
        common_name="Acme Bank Mobile", org_name="Acme Bank Co.", ou_name="Android"
    )
    k_unk, c_unk, _ = _make_custom_cert(
        common_name="Legacy Release", org_name="Legacy FinTech Ltd", ou_name="Unknown"
    )
    (legit_dir / "google_like.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.google.like"), k_g, c_g)
    )
    (legit_dir / "ent_ou_android.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.ent.android"), k_ent, c_ent)
    )
    (legit_dir / "legacy_ou_unknown.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.ent.unknown"), k_unk, c_unk)
    )
    res_legit = run_signer_baseline_sealer([legit_dir])
    assert res_legit.state == "ok"
    assert res_legit.accepted_count == 3
    assert res_legit.rejected_count == 0

    sep_bypass_dir = tmp_path / "sep_bypass"
    sep_bypass_dir.mkdir()
    for idx, (cn, expected_reason) in enumerate(
        [
            ("Android_Debug", "debug_signer_rejected"),
            ("Android  Debug", "debug_signer_rejected"),
            ("aosp_testkey", "aosp_test_signer_rejected"),
            ("Wave_Test_Only", "test_signer_rejected"),
        ]
    ):
        ks, cs, _ = _make_custom_cert(common_name=cn, org_name="Dev")
        p = sep_bypass_dir / f"s{idx}.apk"
        p.write_bytes(_sign_zip_v2_v3(_build_unsigned_apk(f"com.example.sep.s{idx}"), ks, cs))
        r = run_signer_baseline_sealer([p])
        assert r.rejected_by_reason == {expected_reason: 1}, (cn, r.rejected_by_reason)

    # P1-3: Dangling NTFS junction --input triggers input_unsafe_symlink WITHOUT calling Path.exists().
    dangling_target = tmp_path / "dangling_junction"
    orig_lstat = Path.lstat

    class _DanglingReparse:
        st_mode = stat.S_IFDIR | 0o755
        st_size = 0
        st_ino = 0
        st_dev = 0
        st_file_attributes = 0x400

    def _dangling_lstat(self: Path, *args: Any, **kwargs: Any) -> Any:
        if os.path.abspath(self) == os.path.abspath(dangling_target):
            return _DanglingReparse()
        return orig_lstat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", _dangling_lstat)
    res_dang = runner.invoke(
        app,
        [
            "recognize",
            "seal-signer-baseline",
            "--input",
            str(dangling_target),
            "--out",
            str(tmp_path / "dang_out.json"),
        ],
    )
    assert res_dang.exit_code == 2
    assert res_dang.stderr.strip() == "error: input_unsafe_symlink"
    monkeypatch.undo()

    # P2-1: Duplicate/overlapping --input dir arguments do NOT double-count ignored files or candidates.
    dup_dir = tmp_path / "dup_scan"
    (dup_dir / "nested").mkdir(parents=True)
    (dup_dir / "note.txt").write_text("ignored", encoding="utf-8")
    (dup_dir / "nested" / "app.apk").write_bytes(
        _sign_zip_v2_v3(_build_unsigned_apk("com.example.dup.scan"), k1, c1)
    )
    res_once = run_signer_baseline_sealer([dup_dir])
    res_twice = run_signer_baseline_sealer([dup_dir, dup_dir, dup_dir / "nested"])
    assert res_once.discovered_count == res_twice.discovered_count == 1
    assert res_once.ignored_non_package_files == res_twice.ignored_non_package_files == 1
    assert res_once.sealed_bytes == res_twice.sealed_bytes


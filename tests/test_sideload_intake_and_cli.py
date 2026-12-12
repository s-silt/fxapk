"""End-to-end tests for M4: fetch_intake sideload_assessment + fxapk recognize sideload CLI."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import zipfile
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from fxapk.cli import app
from fxapk.core import fetch_intake
from fxapk.core.offline_review.runner import write_json
from fxapk.core.sideload_trust import (
    INSTALL_SOURCE_RECEIPT_SCHEMA,
    MODEL_SCOPE_POLICY,
    TRUSTED_BASELINE_SCHEMA,
    seal_trusted_signer_baseline,
)
from tests.test_sideload_m1_trust_gate import (
    _build_custom_v2_apk,
    _build_unsigned_zip,
    _make_key_and_cert,
    _sign_zip_v2_v3,
)


def _high_risk_web_report(
    *, host: str = "portal.dropper-pair.test", cashier: bool = False
) -> dict[str, Any]:
    return {
        "analysis_status": "complete",
        "meta": {
            "online": False,
            "web_sideload_surface": {
                "anti_intercept": {
                    "detected": not cashier,
                    "categories": ["pure_mode_disable"] if not cashier else [],
                },
                "clipboard_bridge": {"coupled_attribution": not cashier},
                "dual_platform_trampoline": {
                    "android_apk_trigger": True,
                    "dual_platform_cooccurrence": not cashier,
                    "declared_apk_sha256s": [],
                },
                "business_dom_topology": {
                    "invite_only_auth_form": cashier,
                    "fund_cashier_topology": cashier,
                    "live_support_widget": cashier,
                    "trading_task_widget": False,
                },
            },
        },
        "endpoints": [{"kind": "url", "value": f"https://{host}/download.html"}],
        "leads": [],
        "findings": [],
    }


def _clean_enterprise_web_report(*, host: str = "portal.corp-oa.test") -> dict[str, Any]:
    return {
        "analysis_status": "complete",
        "meta": {
            "online": False,
            "web_sideload_surface": {
                "anti_intercept": {"detected": False, "categories": []},
                "clipboard_bridge": {"coupled_attribution": False},
                "dual_platform_trampoline": {
                    "android_apk_trigger": True,
                    "dual_platform_cooccurrence": False,
                    "declared_apk_sha256s": [],
                },
                "business_dom_topology": {
                    "invite_only_auth_form": False,
                    "fund_cashier_topology": False,
                    "live_support_widget": True,
                    "trading_task_widget": False,
                },
            },
        },
        "endpoints": [{"kind": "url", "value": f"https://{host}/oa-download.html"}],
        "leads": [],
        "findings": [],
    }


def _shell_apk_report(
    *,
    sample_sha256: str,
    package_name: str = "com.example.shell.dropper",
    api_host: str = "api.dropper-pair.test",
    include_secret_lead: bool = False,
    debug_cert: bool = True,
) -> dict[str, Any]:
    leads: list[dict[str, Any]] = []
    if include_secret_lead:
        leads.append(
            {
                "category": "WALLET_SECRET",
                "value": "synthetic-mnemonic-secret-never-echo-998877",
                "confidence": "HIGH",
            }
        )
    return {
        "schema_version": "1.2",
        "package_name": package_name,
        "analysis_status": "complete",
        "meta": {
            "package_name": package_name,
            "sample_sha256": sample_sha256,
            "online": False,
            "is_hardened": True,
            "webview_signal_count": 3,
            "permissions": ["android.permission.REQUEST_INSTALL_PACKAGES"],
            "component_totals": {"activity": 2},
            "dex_string_pool": {"suspicious": True},
        },
        "endpoints": [{"kind": "url", "value": f"https://{api_host}/v1/config"}],
        "leads": leads,
        "findings": [{"id": "CERT-DEBUG-KEY"}] if debug_cert else [],
        "analyzer_status": [],
    }


def _fake_intake_setup(
    tmp_path: Path,
    monkeypatch: Any,
    *,
    package_bytes: bytes,
    web_report_payload: dict[str, Any],
    apk_report_payload: dict[str, Any],
    web_state: str = "completed",
    packages: list[dict[str, Any]] | None = None,
) -> Path:
    pkg_sha = hashlib.sha256(package_bytes).hexdigest()
    pkg_list = (
        packages
        if packages is not None
        else [
            {
                "kind": "package",
                "package_kind": "apk",
                "path": "attachments/original.apk",
                "sha256": pkg_sha,
                "size": len(package_bytes),
                "complete": True,
                "validation": {"status": "passed", "reason_code": None},
            }
        ]
    )
    archive = tmp_path / "source.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        for pkg in pkg_list:
            bundle.writestr(pkg["path"], package_bytes)

    monkeypatch.setattr(fetch_intake, "_resolve_executable", lambda value: value)
    monkeypatch.setattr(fetch_intake, "_default_fxapk", lambda: "synthetic-fxapk")

    def _execute(command: list[str], prefix: Path, deadline: float) -> dict[str, Any]:
        out_dir = Path(command[command.index("--out") + 1])
        out_dir.mkdir(parents=True)
        if command[1] == "analyze-data":
            shutil.copyfile(archive, out_dir / "source.zip")
            (out_dir / "report").mkdir()
            write_json(out_dir / "report" / "input.json", web_report_payload)
            write_json(
                out_dir / "analysis.json",
                {
                    "schema_version": "fxfetch.analysis-handoff.v1",
                    "source_archive": {
                        "sha256": fetch_intake.file_hash(archive, 10_000_000),
                        "integrity_verified": True,
                    },
                    "source_manifest": {"attachments": pkg_list, "external_packages": []},
                    "analysis": {
                        "state": web_state,
                        "reason_code": "web_failed" if web_state == "failed" else None,
                        "report": {
                            "sha256": fetch_intake.file_hash(
                                out_dir / "report" / "input.json", 10_000_000
                            ),
                            "load_errors": [],
                        },
                    },
                },
            )
        else:
            write_json(out_dir / "original.json", apk_report_payload)
            (out_dir / "original.html").write_text("<html>synthetic</html>", encoding="utf-8")
        return {
            "state": "ok",
            "reason_codes": [],
            "returncode": 0,
            "timed_out": False,
            "process_tree_complete": True,
        }

    monkeypatch.setattr(fetch_intake, "_process", _execute)
    return archive


def test_fetch_intake_sideload_assessment_l1_primary_preserves_stages_contract(
    tmp_path: Path, monkeypatch: Any
) -> None:
    apk_bytes = _build_unsigned_zip("com.example.shell.dropper")
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()
    archive = _fake_intake_setup(
        tmp_path,
        monkeypatch,
        package_bytes=apk_bytes,
        web_report_payload=_high_risk_web_report(host="cdn.unrelated-landing.test"),
        apk_report_payload=_shell_apk_report(
            sample_sha256=apk_sha,
            package_name="com.example.shell.dropper",
            api_host="api.other-backend.test",
        ),
    )

    out_dir = tmp_path / "intake-out"
    receipt = fetch_intake.run(archive, out_dir)

    assert receipt["state"] == "ok"
    assert [row["id"] for row in receipt["stages"][:4]] == [
        "web",
        "packages",
        "targeted_reviews",
        "package-001",
    ]
    sa = receipt["sideload_assessment"]
    assert sa["schema_version"] == "fxapk.sideload-assessment.v1"
    assert sa["state"] == "evaluated"
    assert sa["online"] is False
    assert sa["runtime_observed"] is False
    assert sa["summary"] == {
        "evaluated_packages": 1,
        "exempted_packages": 0,
        "primary_candidates": 1,
        "review_only_candidates": 0,
    }
    assert len(sa["items"]) == 1
    item = sa["items"][0]
    assert item["stage_id"] == "package-001"
    assert item["attribution"]["level"] == "L1_DELIVERY_HASH_VERIFIED"
    assert item["primary"]["triggered"] is True
    assert item["review"]["triggered"] is True

    persisted = json.loads((out_dir / "intake.json").read_text(encoding="utf-8"))
    assert persisted["sideload_assessment"]["summary"]["primary_candidates"] == 1


def test_fetch_intake_web_only_archive_degrades_sideload_cleanly(
    tmp_path: Path, monkeypatch: Any
) -> None:
    archive = _fake_intake_setup(
        tmp_path,
        monkeypatch,
        package_bytes=b"",
        web_report_payload=_high_risk_web_report(),
        apk_report_payload={},
        packages=[],
    )

    receipt = fetch_intake.run(archive, tmp_path / "web-only")
    assert receipt["state"] == "partial" or receipt["state"] == "ok"
    sa = receipt["sideload_assessment"]
    assert sa["state"] == "degraded"
    assert sa["reason_codes"] == ["no_analyzed_apk_packages"]
    assert sa["items"] == []
    assert sa["summary"]["evaluated_packages"] == 0


def test_fetch_intake_web_failure_degrades_sideload_without_breaking_apk(
    tmp_path: Path, monkeypatch: Any
) -> None:
    apk_bytes = _build_unsigned_zip("com.example.shell.dropper")
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()
    archive = _fake_intake_setup(
        tmp_path,
        monkeypatch,
        package_bytes=apk_bytes,
        web_report_payload=_high_risk_web_report(),
        apk_report_payload=_shell_apk_report(sample_sha256=apk_sha),
        web_state="failed",
    )

    receipt = fetch_intake.run(archive, tmp_path / "web-failed")
    assert receipt["state"] == "partial"
    assert receipt["stages"][3]["state"] == "ok"
    sa = receipt["sideload_assessment"]
    assert sa["state"] == "degraded"
    assert sa["reason_codes"] == ["web_report_unavailable"]
    assert sa["items"] == []


def test_fetch_intake_v2_verified_apk_exempted_by_sealed_baseline(
    tmp_path: Path, monkeypatch: Any
) -> None:
    priv, cert_der, cert_sha = _make_key_and_cert(kind="rsa")
    pkg = "com.example.verified.vendor"
    signed_apk = _sign_zip_v2_v3(_build_unsigned_zip(pkg), priv, cert_der, include_v2=True)
    apk_sha = hashlib.sha256(signed_apk).hexdigest()

    baseline_bytes = seal_trusted_signer_baseline(
        {
            "schema_version": TRUSTED_BASELINE_SCHEMA,
            "model_scope": MODEL_SCOPE_POLICY,
            "entries": [
                {
                    "vendor_id": "synthetic_verified_vendor",
                    "display_name": "Synthetic Vendor",
                    "package_names": [pkg],
                    "package_prefixes": [],
                    "trusted_cert_sha256s": [cert_sha],
                    "verification_status": "verified_signer_pin",
                }
            ],
        }
    )
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_bytes(baseline_bytes)

    archive = _fake_intake_setup(
        tmp_path,
        monkeypatch,
        package_bytes=signed_apk,
        web_report_payload=_high_risk_web_report(),
        apk_report_payload=_shell_apk_report(
            sample_sha256=apk_sha, package_name=pkg, debug_cert=False
        ),
    )

    receipt = fetch_intake.run(
        archive, tmp_path / "exempt-out", sideload_signer_baseline=baseline_path
    )
    assert receipt["state"] == "ok"
    sa = receipt["sideload_assessment"]
    assert sa["state"] == "evaluated"
    assert sa["summary"] == {
        "evaluated_packages": 1,
        "exempted_packages": 1,
        "primary_candidates": 0,
        "review_only_candidates": 0,
    }
    item = sa["items"][0]
    assert item["exemption"]["exempt"] is True
    assert item["exemption"]["exemption_basis"] == "verified_apk_signer_baseline"
    assert item["primary"]["triggered"] is False
    assert item["review"]["triggered"] is False


def test_fetch_intake_enterprise_oa_not_flagged_primary(
    tmp_path: Path, monkeypatch: Any
) -> None:
    apk_bytes = _build_unsigned_zip("com.example.corp.oa")
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()
    oa_apk_report = {
        "schema_version": "1.2",
        "package_name": "com.example.corp.oa",
        "analysis_status": "complete",
        "meta": {
            "package_name": "com.example.corp.oa",
            "sample_sha256": apk_sha,
            "online": False,
            "is_hardened": True,
            "webview_signal_count": 2,
            "permissions": ["android.permission.REQUEST_INSTALL_PACKAGES"],
            "component_totals": {"activity": 25},
        },
        "endpoints": [
            {"kind": "url", "value": "https://api.corp-oa.test/v1/auth"}
        ],
        "leads": [],
        "findings": [],
        "analyzer_status": [],
    }
    archive = _fake_intake_setup(
        tmp_path,
        monkeypatch,
        package_bytes=apk_bytes,
        web_report_payload=_clean_enterprise_web_report(host="portal.corp-oa.test"),
        apk_report_payload=oa_apk_report,
    )

    receipt = fetch_intake.run(archive, tmp_path / "oa-out")
    assert receipt["state"] == "ok"
    sa = receipt["sideload_assessment"]
    assert sa["state"] == "evaluated"
    assert sa["summary"]["primary_candidates"] == 0
    assert sa["items"][0]["primary"]["triggered"] is False


def test_fetch_intake_corrupt_baseline_fails_sideload_gracefully_without_failing_intake(
    tmp_path: Path, monkeypatch: Any
) -> None:
    apk_bytes = _build_unsigned_zip("com.example.shell.dropper")
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()
    bad_baseline = tmp_path / "secret-dir-sentinel-baseline.json"
    bad_baseline.write_text('{"corrupt": true}', encoding="utf-8")

    archive = _fake_intake_setup(
        tmp_path,
        monkeypatch,
        package_bytes=apk_bytes,
        web_report_payload=_high_risk_web_report(),
        apk_report_payload=_shell_apk_report(sample_sha256=apk_sha),
    )

    receipt = fetch_intake.run(
        archive, tmp_path / "bad-baseline-out", sideload_signer_baseline=bad_baseline
    )
    assert receipt["state"] == "partial"
    sa = receipt["sideload_assessment"]
    assert sa["state"] == "failed"
    assert sa["reason_codes"] == ["noncanonical_bytes"]
    assert sa["exception_type"] == "TrustedSignerBaselineError"
    assert "secret-dir-sentinel" not in json.dumps(sa)


def test_cli_recognize_sideload_l2_social_pair_triggers_primary_and_redacts_secrets(
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    sample_sha = "1" * 64
    web_path = tmp_path / "web.json"
    apk_path = tmp_path / "apk.json"
    out_path = tmp_path / "sideload.json"

    web_path.write_text(
        json.dumps(_high_risk_web_report(host="download.dropper-pair.test")),
        encoding="utf-8",
    )
    apk_path.write_text(
        json.dumps(
            _shell_apk_report(
                sample_sha256=sample_sha,
                api_host="api.dropper-pair.test",
                include_secret_lead=True,
            )
        ),
        encoding="utf-8",
    )

    res = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_path),
            "--out",
            str(out_path),
        ],
    )
    assert res.exit_code == 0, res.stderr
    assert "attribution=L2_EMBEDDED_ORIGIN_VERIFIED" in res.stdout
    assert "primary=True" in res.stdout
    assert "review=True" in res.stdout
    assert "synthetic-mnemonic-secret-never-echo-998877" not in res.stdout + res.stderr

    doc = json.loads(out_path.read_text(encoding="utf-8"))
    assert doc["schema_version"] == "fxapk.sideload-assessment.v1"
    assert doc["state"] == "evaluated"
    assert doc["binding_mode"] == "auto"
    assert doc["summary"]["primary_candidates"] == 1
    assert doc["items"][0]["attribution"]["level"] == "L2_EMBEDDED_ORIGIN_VERIFIED"
    assert doc["items"][0]["attribution"]["matched_origins"] == ["dropper-pair.test"]
    assert "synthetic-mnemonic-secret-never-echo-998877" not in out_path.read_text(encoding="utf-8")


def test_cli_recognize_sideload_declared_pair_on_shared_hosting_caps_at_review(
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    sample_sha = "2" * 64
    web_path = tmp_path / "web.json"
    apk_path = tmp_path / "apk.json"
    out_declared = tmp_path / "declared.json"
    out_auto = tmp_path / "auto.json"

    # Shared hosting pages.dev MUST NOT establish L2 origin binding.
    web_path.write_text(
        json.dumps(_high_risk_web_report(host="campaign-a.pages.dev")),
        encoding="utf-8",
    )
    apk_path.write_text(
        json.dumps(
            _shell_apk_report(
                sample_sha256=sample_sha,
                api_host="campaign-b.pages.dev",
            )
        ),
        encoding="utf-8",
    )

    res_decl = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_path),
            "--binding-mode",
            "declared-pair",
            "--out",
            str(out_declared),
        ],
    )
    assert res_decl.exit_code == 0, res_decl.stderr
    assert "attribution=L3_DECLARED_UNVERIFIED" in res_decl.stdout
    assert "primary=False" in res_decl.stdout
    assert "review=True" in res_decl.stdout
    doc = json.loads(out_declared.read_text(encoding="utf-8"))
    assert doc["summary"] == {
        "evaluated_packages": 1,
        "exempted_packages": 0,
        "primary_candidates": 0,
        "review_only_candidates": 1,
    }

    res_auto = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_path),
            "--binding-mode",
            "auto",
            "--out",
            str(out_auto),
        ],
    )
    assert res_auto.exit_code == 0, res_auto.stderr
    assert "attribution=NONE" in res_auto.stdout
    assert "primary=False" in res_auto.stdout


def test_cli_recognize_sideload_v2_apk_and_baseline_exempts_both_heads(
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    priv, cert_der, cert_sha = _make_key_and_cert(kind="ec")
    pkg = "com.example.trusted.client"
    signed_apk = _sign_zip_v2_v3(_build_unsigned_zip(pkg), priv, cert_der, include_v2=True, algo_id=0x0201)
    apk_sha = hashlib.sha256(signed_apk).hexdigest()

    apk_file = tmp_path / "trusted.apk"
    apk_file.write_bytes(signed_apk)
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_bytes(
        seal_trusted_signer_baseline(
            {
                "schema_version": TRUSTED_BASELINE_SCHEMA,
                "model_scope": MODEL_SCOPE_POLICY,
                "entries": [
                    {
                        "vendor_id": "trusted_ec_vendor",
                        "display_name": "Trusted EC Vendor",
                        "package_names": [pkg],
                        "package_prefixes": [],
                        "trusted_cert_sha256s": [cert_sha],
                        "verification_status": "verified_signer_pin",
                    }
                ],
            }
        )
    )
    web_path = tmp_path / "web.json"
    apk_rep_path = tmp_path / "apk.json"
    out_path = tmp_path / "out.json"
    web_path.write_text(json.dumps(_high_risk_web_report()), encoding="utf-8")
    apk_rep_path.write_text(
        json.dumps(
            _shell_apk_report(sample_sha256=apk_sha, package_name=pkg, debug_cert=False)
        ),
        encoding="utf-8",
    )

    res = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_rep_path),
            "--apk",
            str(apk_file),
            "--signer-baseline",
            str(baseline_file),
            "--out",
            str(out_path),
        ],
    )
    assert res.exit_code == 0, res.stderr
    assert "exempt=True" in res.stdout
    assert "primary=False" in res.stdout
    assert "review=False" in res.stdout
    doc = json.loads(out_path.read_text(encoding="utf-8"))
    assert doc["items"][0]["exemption"]["exempt"] is True
    assert doc["items"][0]["primary"]["triggered"] is False
    assert doc["items"][0]["review"]["triggered"] is False


def test_cli_recognize_sideload_rejects_apk_sha_mismatch_and_existing_out_without_leaking_paths(
    tmp_path: Path,
) -> None:
    runner = CliRunner()
    sentinel_dir = tmp_path / "sensitive-path-sentinel-xyz"
    sentinel_dir.mkdir()
    apk_file = sentinel_dir / "sample.apk"
    apk_file.write_bytes(_build_unsigned_zip("com.example.shell.dropper"))

    web_path = sentinel_dir / "web.json"
    apk_rep_path = sentinel_dir / "apk.json"
    out_path = sentinel_dir / "result.json"
    web_path.write_text(json.dumps(_high_risk_web_report()), encoding="utf-8")
    apk_rep_path.write_text(
        json.dumps(_shell_apk_report(sample_sha256="f" * 64)),
        encoding="utf-8",
    )

    res_mismatch = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_rep_path),
            "--apk",
            str(apk_file),
            "--out",
            str(out_path),
        ],
    )
    assert res_mismatch.exit_code == 2
    assert res_mismatch.stderr.strip() == "error: apk_sha256_mismatch"
    assert "sensitive-path-sentinel-xyz" not in res_mismatch.stdout + res_mismatch.stderr
    assert not out_path.exists()

    # Create-only output guard.
    out_path.write_text("existing-content", encoding="utf-8")
    res_exists = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_rep_path),
            "--out",
            str(out_path),
        ],
    )
    assert res_exists.exit_code == 2
    assert res_exists.stderr.strip() == "error: output_exists"
    assert out_path.read_text(encoding="utf-8") == "existing-content"


def test_cli_recognize_sideload_install_source_receipt_opt_in_gate(tmp_path: Path) -> None:
    runner = CliRunner()
    sample_sha = "3" * 64
    pkg = "com.example.store.app"
    web_path = tmp_path / "web.json"
    apk_rep_path = tmp_path / "apk.json"
    receipt_path = tmp_path / "receipt.json"

    web_path.write_text(json.dumps(_high_risk_web_report(cashier=True)), encoding="utf-8")
    apk_rep_path.write_text(
        json.dumps(
            {
                "schema_version": "1.2",
                "package_name": pkg,
                "analysis_status": "complete",
                "meta": {
                    "package_name": pkg,
                    "sample_sha256": sample_sha,
                    "online": False,
                    "is_hardened": True,
                    "webview_signal_count": 2,
                },
                "install_capture_context": {
                    "capture_session_id": "sess-cli-store-001",
                    "install_update_time_ms": 1_700_000_000_000,
                    "captured_at_ms": 1_700_000_005_000,
                },
                "endpoints": [
                    {
                        "kind": "url",
                        "value": "https://api.dropper-pair.test/v1",
                    }
                ],
                "leads": [],
                "findings": [],
            }
        ),
        encoding="utf-8",
    )
    receipt_path.write_text(
        json.dumps(
            {
                "schema_version": INSTALL_SOURCE_RECEIPT_SCHEMA,
                "sample_sha256": sample_sha,
                "package_name": pkg,
                "initiating_package_name": "com.huawei.appmarket",
                "installing_package_name": "com.huawei.appmarket",
                "originating_package_name": None,
                "package_source": "PACKAGE_SOURCE_STORE",
                "collector_attestation": "trusted_ondevice_agent",
                "capture_session_id": "sess-cli-store-001",
                "install_update_time_ms": 1_700_000_000_000,
                "captured_at_ms": 1_700_000_004_000,
            }
        ),
        encoding="utf-8",
    )

    out_default = tmp_path / "default.json"
    res_default = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_rep_path),
            "--install-source-receipt",
            str(receipt_path),
            "--out",
            str(out_default),
        ],
    )
    assert res_default.exit_code == 0, res_default.stderr
    assert "exempt=False" in res_default.stdout
    assert "primary=True" in res_default.stdout

    out_optin = tmp_path / "optin.json"
    res_optin = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_rep_path),
            "--install-source-receipt",
            str(receipt_path),
            "--allow-install-source-exemption",
            "--out",
            str(out_optin),
        ],
    )
    assert res_optin.exit_code == 0, res_optin.stderr
    assert "exempt=True" in res_optin.stdout
    assert "primary=False" in res_optin.stdout
    assert "review=False" in res_optin.stdout


def test_cli_recognize_sideload_rejects_invalid_inputs_opaquely(tmp_path: Path) -> None:
    runner = CliRunner()
    bad_json = tmp_path / "bad.json"
    bad_json.write_text('["sentinel-array-payload"]', encoding="utf-8")
    good_json = tmp_path / "good.json"
    good_json.write_text(json.dumps({"meta": {}}), encoding="utf-8")

    res_mode = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(good_json),
            "--apk-report",
            str(good_json),
            "--binding-mode",
            "force-l1",
            "--out",
            str(tmp_path / "out1.json"),
        ],
    )
    assert res_mode.exit_code == 2
    assert res_mode.stderr.strip() == "error: invalid_binding_mode"

    res_arr = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(bad_json),
            "--apk-report",
            str(good_json),
            "--out",
            str(tmp_path / "out2.json"),
        ],
    )
    assert res_arr.exit_code == 2
    assert res_arr.stderr.strip() == "error: web_report_invalid"
    assert "sentinel-array-payload" not in res_arr.stdout + res_arr.stderr


def test_redteam3_m4_cli_handoff_binding_missing_sha_and_duplicate_keys(tmp_path: Path) -> None:
    runner = CliRunner()
    apk_bytes = _build_unsigned_zip("com.example.shell.dropper")
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()
    web_path = tmp_path / "web.json"
    other_web_path = tmp_path / "other_web.json"
    apk_rep_path = tmp_path / "apk.json"
    apk_file = tmp_path / "sample.apk"
    apk_file.write_bytes(apk_bytes)

    web_bytes = json.dumps(_high_risk_web_report(host="cdn.case-a.test")).encode("utf-8")
    web_path.write_bytes(web_bytes)
    web_sha = hashlib.sha256(web_bytes).hexdigest()
    other_web_path.write_text(
        json.dumps(_high_risk_web_report(host="cdn.case-b.test")), encoding="utf-8"
    )
    apk_rep_path.write_text(
        json.dumps(
            _shell_apk_report(sample_sha256=apk_sha, api_host="api.unrelated-c2.test")
        ),
        encoding="utf-8",
    )

    valid_handoff = {
        "schema_version": "fxfetch.analysis-handoff.v1",
        "state": "completed",
        "source_archive": {"sha256": "a" * 64, "integrity_verified": True},
        "source_manifest": {
            "attachments": [
                {
                    "kind": "package",
                    "package_kind": "apk",
                    "complete": True,
                    "sha256": apk_sha,
                    "validation": {"status": "passed"},
                }
            ]
        },
        "analysis": {"state": "completed", "report": {"sha256": web_sha, "load_errors": []}},
    }
    handoff_path = tmp_path / "handoff.json"
    handoff_path.write_text(json.dumps(valid_handoff), encoding="utf-8")

    # Valid matching handoff + verified --apk + web_report grants L1 primary=True.
    out_ok = tmp_path / "l1_ok.json"
    res_ok = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_rep_path),
            "--apk",
            str(apk_file),
            "--handoff",
            str(handoff_path),
            "--out",
            str(out_ok),
        ],
    )
    assert res_ok.exit_code == 0, res_ok.stderr
    assert "attribution=L1_DELIVERY_HASH_VERIFIED" in res_ok.stdout
    assert "primary=True" in res_ok.stdout
    doc_ok = json.loads(out_ok.read_text(encoding="utf-8"))
    assert "static_cert_review_reason" in doc_ok["items"][0]["exemption"]

    # P1-8: --handoff WITHOUT verified --apk MUST refuse unverified L1a spoofing.
    out_no_apk = tmp_path / "l1_no_apk.json"
    res_no_apk = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_rep_path),
            "--handoff",
            str(handoff_path),
            "--out",
            str(out_no_apk),
        ],
    )
    assert res_no_apk.exit_code == 0, res_no_apk.stderr
    assert "attribution=NONE" in res_no_apk.stdout
    assert "primary=False" in res_no_apk.stdout

    # P0-1: Cross-case handoff paired with a different web_report MUST fail closed.
    res_cross = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(other_web_path),
            "--apk-report",
            str(apk_rep_path),
            "--handoff",
            str(handoff_path),
            "--out",
            str(tmp_path / "l1_cross.json"),
        ],
    )
    assert res_cross.exit_code == 2
    assert res_cross.stderr.strip() == "error: handoff_web_report_mismatch"

    # P0-1: Unverified or failed handoff MUST fail closed.
    bad_handoff = dict(valid_handoff)
    bad_handoff["source_archive"] = {"sha256": "a" * 64, "integrity_verified": False}
    bad_handoff_path = tmp_path / "bad_handoff.json"
    bad_handoff_path.write_text(json.dumps(bad_handoff), encoding="utf-8")
    res_unv = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_rep_path),
            "--handoff",
            str(bad_handoff_path),
            "--out",
            str(tmp_path / "l1_unv.json"),
        ],
    )
    assert res_unv.exit_code == 2
    assert res_unv.stderr.strip() == "error: handoff_not_verified"

    # P1-4: Duplicate keys in security receipts (--handoff / --install-source-receipt) rejected.
    dup_handoff = tmp_path / "dup_handoff.json"
    dup_handoff.write_text(
        '{"schema_version":"fxfetch.analysis-handoff.v1","schema_version":"fxfetch.analysis-handoff.v1"}',
        encoding="utf-8",
    )
    res_dup = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_rep_path),
            "--handoff",
            str(dup_handoff),
            "--out",
            str(tmp_path / "dup.json"),
        ],
    )
    assert res_dup.exit_code == 2
    assert res_dup.stderr.strip() == "error: handoff_invalid"

    # P0-2: --apk paired with apk_report missing/null meta.sample_sha256 MUST fail closed
    # (prevents Layer-2 InstallSourceReceipt bypass via unrelated benign APK).
    missing_sha_rep = tmp_path / "apk_no_sha.json"
    missing_sha_rep.write_text(
        json.dumps({"package_name": "com.example.shell.dropper", "meta": {"sample_sha256": None}}),
        encoding="utf-8",
    )
    res_no_sha = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(missing_sha_rep),
            "--apk",
            str(apk_file),
            "--allow-install-source-exemption",
            "--out",
            str(tmp_path / "no_sha.json"),
        ],
    )
    assert res_no_sha.exit_code == 2
    assert res_no_sha.stderr.strip() == "error: apk_report_sample_sha256_missing"

    # P1-4: Invalid output target (existing directory) fails closed with no path leak.
    dir_out = tmp_path / "existing-dir-sentinel"
    dir_out.mkdir()
    res_dir = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_path),
            "--apk-report",
            str(apk_rep_path),
            "--out",
            str(dir_out),
        ],
    )
    assert res_dir.exit_code == 2
    assert res_dir.stderr.strip() == "error: output_exists"
    assert "existing-dir-sentinel" not in res_dir.stdout + res_dir.stderr


def test_redteam3_m4_intake_dedup_load_errors_unembedded_and_cli_option(
    tmp_path: Path, monkeypatch: Any
) -> None:
    # P1-6: fxapk intake-fetch CLI exposes and forwards --sideload-signer-baseline.
    import typer.main

    click_app = typer.main.get_command(app)
    commands_map = getattr(click_app, "commands", None)
    assert isinstance(commands_map, dict) and "intake-fetch" in commands_map
    intake_cmd = commands_map["intake-fetch"]
    assert "--sideload-signer-baseline" in {
        opt
        for param in getattr(intake_cmd, "params", ())
        for opt in getattr(param, "opts", ())
    }
    runner = CliRunner()
    help_res = runner.invoke(
        app,
        ["intake-fetch", "--help"],
        env={"COLUMNS": "200", "NO_COLOR": "1", "TERM": "dumb"},
    )
    assert help_res.exit_code == 0
    plain_help = re.sub(r"\x1b\[[0-9;]*m", "", help_res.stdout)
    assert "--sideload-signer-bas" in plain_help

    # P1-5: Duplicate package sha256 stages must NOT overwrite stage-1 report or double-count summary;
    # web load_errors must surface web_analysis_incomplete; unembedded_packages must surface
    # external_package_bytes_missing.
    apk_bytes = _build_unsigned_zip("com.example.shell.dropper")
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()
    dup_packages = [
        {
            "kind": "package",
            "package_kind": "apk",
            "path": "attachments/first.apk",
            "sha256": apk_sha,
            "size": len(apk_bytes),
            "complete": True,
            "validation": {"status": "passed", "reason_code": None},
        },
        {
            "kind": "package",
            "package_kind": "apk",
            "path": "attachments/second.apk",
            "sha256": apk_sha,
            "size": len(apk_bytes),
            "complete": True,
            "validation": {"status": "passed", "reason_code": None},
        },
    ]
    archive = tmp_path / "dup_source.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        for pkg in dup_packages:
            bundle.writestr(pkg["path"], apk_bytes)

    monkeypatch.setattr(fetch_intake, "_resolve_executable", lambda value: value)
    monkeypatch.setattr(fetch_intake, "_default_fxapk", lambda: "synthetic-fxapk")
    call_idx = 0

    def _exec(command: list[str], prefix: Path, deadline: float) -> dict[str, Any]:
        nonlocal call_idx
        out_dir = Path(command[command.index("--out") + 1])
        out_dir.mkdir(parents=True)
        if command[1] == "analyze-data":
            shutil.copyfile(archive, out_dir / "source.zip")
            (out_dir / "report").mkdir()
            write_json(out_dir / "report" / "input.json", _high_risk_web_report())
            write_json(
                out_dir / "analysis.json",
                {
                    "schema_version": "fxfetch.analysis-handoff.v1",
                    "source_archive": {
                        "sha256": fetch_intake.file_hash(archive, 10_000_000),
                        "integrity_verified": True,
                    },
                    "source_manifest": {
                        "attachments": dup_packages,
                        "external_packages": [{"kind": "apk", "embedded_path": None}],
                    },
                    "analysis": {
                        "state": "completed",
                        "reason_code": None,
                        "report": {
                            "sha256": fetch_intake.file_hash(
                                out_dir / "report" / "input.json", 10_000_000
                            ),
                            "load_errors": ["truncated_har"],
                        },
                    },
                },
            )
        else:
            call_idx += 1
            rep = _shell_apk_report(sample_sha256=apk_sha)
            if call_idx == 2:
                rep["analysis_status"] = "partial"
            write_json(out_dir / "original.json", rep)
            (out_dir / "original.html").write_text("<html>ok</html>", encoding="utf-8")
        return {
            "state": "ok",
            "reason_codes": [],
            "returncode": 0,
            "timed_out": False,
            "process_tree_complete": True,
        }

    monkeypatch.setattr(fetch_intake, "_process", _exec)
    receipt = fetch_intake.run(archive, tmp_path / "dup-out")
    sa = receipt["sideload_assessment"]
    assert sa["state"] == "evaluated"
    assert sa["summary"]["evaluated_packages"] == 1
    assert sa["summary"]["primary_candidates"] == 1
    assert "duplicate_package_sha256_deduplicated" in sa["reason_codes"]
    assert "web_analysis_incomplete" in sa["reason_codes"]
    assert "external_package_bytes_missing" in sa["reason_codes"]
    assert sa["items"][0]["stage_id"] == "package-001"

    # Expired deadline degrades cleanly.
    degraded = fetch_intake._project_sideload_assessment(
        output=tmp_path,
        handoff={},
        web_report=_high_risk_web_report(),
        stage_apk_reports={},
        stages=[],
        source_sha256="b" * 64,
        deadline=0.0,
    )
    assert degraded["state"] == "degraded"
    assert degraded["reason_codes"] == ["intake_time_budget"]


def test_blindspot4_fetch_intake_multi_apk_isolation_and_unevaluated_gap(
    tmp_path: Path, monkeypatch: Any
) -> None:
    # Case A: 2 embedded APKs — package-001 valid shell dropper, package-002 corrupt/validation failed.
    # package-001 must still evaluate cleanly while surfacing apk_package_unevaluated without cross-contamination.
    good_apk = _build_unsigned_zip("com.example.shell.dropper")
    good_sha = hashlib.sha256(good_apk).hexdigest()
    bad_apk = b"not-a-valid-apk-payload"
    bad_sha = hashlib.sha256(bad_apk).hexdigest()
    assert good_sha != bad_sha

    mixed_packages = [
        {
            "kind": "package",
            "package_kind": "apk",
            "path": "attachments/valid.apk",
            "sha256": good_sha,
            "size": len(good_apk),
            "complete": True,
            "validation": {"status": "passed", "reason_code": None},
        },
        {
            "kind": "package",
            "package_kind": "apk",
            "path": "attachments/corrupt.apk",
            "sha256": bad_sha,
            "size": len(bad_apk),
            "complete": False,
            "validation": {"status": "failed", "reason_code": "truncated_download"},
        },
    ]
    archive_mixed = tmp_path / "mixed_multi_apk.zip"
    with zipfile.ZipFile(archive_mixed, "w") as bundle:
        bundle.writestr("attachments/valid.apk", good_apk)
        bundle.writestr("attachments/corrupt.apk", bad_apk)

    monkeypatch.setattr(fetch_intake, "_resolve_executable", lambda value: value)
    monkeypatch.setattr(fetch_intake, "_default_fxapk", lambda: "synthetic-fxapk")

    def _exec_mixed(command: list[str], prefix: Path, deadline: float) -> dict[str, Any]:
        out_dir = Path(command[command.index("--out") + 1])
        out_dir.mkdir(parents=True)
        if command[1] == "analyze-data":
            shutil.copyfile(archive_mixed, out_dir / "source.zip")
            (out_dir / "report").mkdir()
            write_json(out_dir / "report" / "input.json", _high_risk_web_report())
            write_json(
                out_dir / "analysis.json",
                {
                    "schema_version": "fxfetch.analysis-handoff.v1",
                    "source_archive": {
                        "sha256": fetch_intake.file_hash(archive_mixed, 10_000_000),
                        "integrity_verified": True,
                    },
                    "source_manifest": {"attachments": mixed_packages, "external_packages": []},
                    "analysis": {
                        "state": "completed",
                        "reason_code": None,
                        "report": {
                            "sha256": fetch_intake.file_hash(
                                out_dir / "report" / "input.json", 10_000_000
                            ),
                            "load_errors": [],
                        },
                    },
                },
            )
        else:
            write_json(out_dir / "original.json", _shell_apk_report(sample_sha256=good_sha))
            (out_dir / "original.html").write_text("<html>ok</html>", encoding="utf-8")
        return {
            "state": "ok",
            "reason_codes": [],
            "returncode": 0,
            "timed_out": False,
            "process_tree_complete": True,
        }

    monkeypatch.setattr(fetch_intake, "_process", _exec_mixed)
    receipt_mixed = fetch_intake.run(archive_mixed, tmp_path / "mixed-out")
    assert receipt_mixed["state"] == "partial"
    sa_mixed = receipt_mixed["sideload_assessment"]
    assert sa_mixed["state"] == "evaluated"
    assert sa_mixed["summary"]["evaluated_packages"] == 1
    assert sa_mixed["summary"]["primary_candidates"] == 1
    assert "apk_package_unevaluated" in sa_mixed["reason_codes"]
    assert len(sa_mixed["items"]) == 1
    assert sa_mixed["items"][0]["stage_id"] == "package-001"
    assert sa_mixed["items"][0]["sample_sha256"] == good_sha

    # Case B: 2 distinct valid APKs (1 trusted/exempted via baseline + 1 unverified dropper)
    # in the same archive MUST remain strictly isolated by stage_id and sample_sha256.
    priv, cert_der, cert_sha = _make_key_and_cert(kind="ec")
    trusted_pkg = "com.example.trusted.multi"
    trusted_apk = _sign_zip_v2_v3(
        _build_unsigned_zip(trusted_pkg), priv, cert_der, include_v2=True, algo_id=0x0201
    )
    trusted_sha = hashlib.sha256(trusted_apk).hexdigest()
    dropper_apk = _build_unsigned_zip("com.example.dropper.multi")
    dropper_sha = hashlib.sha256(dropper_apk).hexdigest()
    assert trusted_sha != dropper_sha

    baseline_file = tmp_path / "multi_baseline.json"
    baseline_file.write_bytes(
        seal_trusted_signer_baseline(
            {
                "schema_version": TRUSTED_BASELINE_SCHEMA,
                "model_scope": MODEL_SCOPE_POLICY,
                "entries": [
                    {
                        "vendor_id": "trusted_multi_vendor",
                        "display_name": "Trusted Multi Vendor",
                        "package_names": [trusted_pkg],
                        "package_prefixes": [],
                        "trusted_cert_sha256s": [cert_sha],
                        "verification_status": "verified_signer_pin",
                    }
                ],
            }
        )
    )

    pair_packages = [
        {
            "kind": "package",
            "package_kind": "apk",
            "path": "attachments/trusted.apk",
            "sha256": trusted_sha,
            "size": len(trusted_apk),
            "complete": True,
            "validation": {"status": "passed", "reason_code": None},
        },
        {
            "kind": "package",
            "package_kind": "apk",
            "path": "attachments/dropper.apk",
            "sha256": dropper_sha,
            "size": len(dropper_apk),
            "complete": True,
            "validation": {"status": "passed", "reason_code": None},
        },
    ]
    archive_pair = tmp_path / "pair_multi_apk.zip"
    with zipfile.ZipFile(archive_pair, "w") as bundle:
        bundle.writestr("attachments/trusted.apk", trusted_apk)
        bundle.writestr("attachments/dropper.apk", dropper_apk)

    def _exec_pair(command: list[str], prefix: Path, deadline: float) -> dict[str, Any]:
        out_dir = Path(command[command.index("--out") + 1])
        out_dir.mkdir(parents=True)
        if command[1] == "analyze-data":
            shutil.copyfile(archive_pair, out_dir / "source.zip")
            (out_dir / "report").mkdir()
            write_json(out_dir / "report" / "input.json", _high_risk_web_report())
            write_json(
                out_dir / "analysis.json",
                {
                    "schema_version": "fxfetch.analysis-handoff.v1",
                    "source_archive": {
                        "sha256": fetch_intake.file_hash(archive_pair, 10_000_000),
                        "integrity_verified": True,
                    },
                    "source_manifest": {"attachments": pair_packages, "external_packages": []},
                    "analysis": {
                        "state": "completed",
                        "reason_code": None,
                        "report": {
                            "sha256": fetch_intake.file_hash(
                                out_dir / "report" / "input.json", 10_000_000
                            ),
                            "load_errors": [],
                        },
                    },
                },
            )
        else:
            sample_arg = Path(command[command.index("analyze") + 1])
            sha = fetch_intake.file_hash(sample_arg, 10_000_000)
            if sha == trusted_sha:
                rep = _shell_apk_report(
                    sample_sha256=trusted_sha, package_name=trusted_pkg, debug_cert=False
                )
            else:
                rep = _shell_apk_report(
                    sample_sha256=dropper_sha, package_name="com.example.dropper.multi"
                )
            write_json(out_dir / "original.json", rep)
            (out_dir / "original.html").write_text("<html>ok</html>", encoding="utf-8")
        return {
            "state": "ok",
            "reason_codes": [],
            "returncode": 0,
            "timed_out": False,
            "process_tree_complete": True,
        }

    monkeypatch.setattr(fetch_intake, "_process", _exec_pair)
    receipt_pair = fetch_intake.run(
        archive_pair, tmp_path / "pair-out", sideload_signer_baseline=baseline_file
    )
    assert receipt_pair["state"] == "ok"
    sa_pair = receipt_pair["sideload_assessment"]
    assert sa_pair["state"] == "evaluated"
    assert sa_pair["reason_codes"] == []
    assert sa_pair["summary"] == {
        "evaluated_packages": 2,
        "exempted_packages": 1,
        "primary_candidates": 1,
        "review_only_candidates": 0,
    }
    by_stage = {it["stage_id"]: it for it in sa_pair["items"]}
    assert set(by_stage) == {"package-001", "package-002"}
    assert by_stage["package-001"]["sample_sha256"] == trusted_sha
    assert by_stage["package-001"]["exemption"]["exempt"] is True
    assert by_stage["package-001"]["primary"]["triggered"] is False
    assert by_stage["package-001"]["review"]["triggered"] is False
    assert by_stage["package-002"]["sample_sha256"] == dropper_sha
    assert by_stage["package-002"]["exemption"]["exempt"] is False
    assert by_stage["package-002"]["primary"]["triggered"] is True


def test_fetch_intake_consumes_handoff_v1_open_keys_for_spa_and_oa_portal(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Lock fetch_intake.run() end-to-end consumption of rendered_visible_text, clipboard_writes, download_triggers."""
    key, cert_der, _ = _make_key_and_cert(kind="rsa")
    spa_apk = _sign_zip_v2_v3(
        _build_unsigned_zip("com.example.spa.loader"),
        key,
        cert_der,
        include_v2=True,
        v2_apksigner_zero_tail=True,
    )
    spa_sha = hashlib.sha256(spa_apk).hexdigest()
    empty_web = {
        "analysis_status": "complete",
        "meta": {
            "online": False,
            "web_sideload_surface": {
                "anti_intercept": {"detected": False},
                "clipboard_bridge": {"coupled_attribution": False},
                "dual_platform_trampoline": {
                    "android_apk_trigger": False,
                    "dual_platform_cooccurrence": False,
                    "declared_apk_sha256s": [],
                },
                "business_dom_topology": {
                    "invite_only_auth_form": False,
                    "fund_cashier_topology": False,
                    "live_support_widget": False,
                    "trading_task_widget": False,
                },
            },
        },
        "endpoints": [],
        "leads": [],
        "findings": [],
    }
    minimal_apk_rep = {
        "schema_version": "1.2",
        "package_name": "com.example.spa.loader",
        "analysis_status": "complete",
        "meta": {
            "package_name": "com.example.spa.loader",
            "sample_sha256": spa_sha,
            "online": False,
            "permissions": ["android.permission.REQUEST_INSTALL_PACKAGES"],
            "component_totals": {"activity": 1},
            "service_capabilities": [],
        },
        "endpoints": [],
        "leads": [],
        "findings": [],
        "analyzer_status": [],
    }

    def _run_case(case_dir: Path, handoff_extra: dict[str, Any]) -> dict[str, Any]:
        archive = case_dir / "source.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr(f"attachments/packages/{spa_sha}.apk", spa_apk)
        monkeypatch.setattr(fetch_intake, "_resolve_executable", lambda value: value)
        monkeypatch.setattr(fetch_intake, "_default_fxapk", lambda: "synthetic-fxapk")

        def _exec(command: list[str], prefix: Path, deadline: float) -> dict[str, Any]:
            out_dir = Path(command[command.index("--out") + 1])
            out_dir.mkdir(parents=True, exist_ok=True)
            if command[1] == "analyze-data":
                shutil.copyfile(archive, out_dir / "source.zip")
                (out_dir / "report").mkdir(parents=True, exist_ok=True)
                write_json(out_dir / "report" / "input.json", empty_web)
                write_json(
                    out_dir / "analysis.json",
                    {
                        "schema_version": "fxfetch.analysis-handoff.v1",
                        "state": "completed",
                        "source_archive": {
                            "sha256": fetch_intake.file_hash(archive, 10_000_000),
                            "integrity_verified": True,
                        },
                        "source_manifest": {
                            "entry_url": "https://portal.spa-case.test/",
                            "attachments": [
                                {
                                    "kind": "package",
                                    "package_kind": "apk",
                                    "path": f"attachments/packages/{spa_sha}.apk",
                                    "sha256": spa_sha,
                                    "size": len(spa_apk),
                                    "complete": True,
                                    "validation": {"status": "passed", "reason_code": None},
                                }
                            ],
                            "external_packages": [],
                        },
                        "analysis": {
                            "state": "completed",
                            "online": False,
                            "reason_code": None,
                            "report": {
                                "sha256": fetch_intake.file_hash(
                                    out_dir / "report" / "input.json", 10_000_000
                                ),
                                "load_errors": [],
                            },
                        },
                        **handoff_extra,
                    },
                )
            else:
                write_json(out_dir / "original.json", minimal_apk_rep)
                (out_dir / "original.html").write_text("<html>ok</html>", encoding="utf-8")
            return {
                "state": "ok",
                "reason_codes": [],
                "returncode": 0,
                "timed_out": False,
                "process_tree_complete": True,
            }

        monkeypatch.setattr(fetch_intake, "_process", _exec)
        return fetch_intake.run(archive, case_dir / "out")

    # 1. Pure SPA high-risk landing page -> primary == True via open keys.
    spa_dir = tmp_path / "spa"
    spa_dir.mkdir()
    spa_res = _run_case(
        spa_dir,
        {
            "rendered_visible_text": {
                "status": "captured",
                "source_url": "https://portal.spa-case.test/",
                "text": "安装前请关闭纯净模式并无视风险继续安装",
                "sha256": hashlib.sha256(b"spa-text").hexdigest(),
                "byte_length": 54,
                "char_length": 18,
                "truncated": False,
                "visible_controls": [
                    {"tag": "input", "input_type": "text", "name": "invite_code", "form_index": 0},
                    {"tag": "input", "input_type": "text", "name": "usdt_trc20", "form_index": 0},
                ],
                "visible_images": [],
            },
            "clipboard_writes": {
                "status": "captured",
                "events": [
                    {
                        "seq": 1,
                        "source_api": "navigator.clipboard.writeText",
                        "trigger_phase": "auto_load",
                        "payload_text": "INV-8899",
                        "url_param_overlap": False,
                    }
                ],
            },
            "download_triggers": {
                "status": "captured",
                "events": [
                    {
                        "seq": 1,
                        "channel": "browser_attachment_stream",
                        "mechanism": "http_package_response",
                        "target_url": "https://portal.spa-case.test/app.apk",
                        "package_kind": "apk",
                        "delivery_verified": True,
                        "attachment_sha256": spa_sha,
                        "attachment_path": f"attachments/packages/{spa_sha}.apk",
                        "unverified_reason": None,
                    }
                ],
            },
        },
    )
    spa_item = spa_res["sideload_assessment"]["items"][0]
    assert spa_item["attribution"]["level"] == "L1_DELIVERY_HASH_VERIFIED"
    assert spa_item["primary"]["triggered"] is True

    # 2. Enterprise OA portal copying SHA-256 checksum -> primary == False & review == False.
    oa_dir = tmp_path / "oa"
    oa_dir.mkdir()
    oa_res = _run_case(
        oa_dir,
        {
            "rendered_visible_text": {
                "status": "captured",
                "source_url": "https://portal.spa-case.test/",
                "text": "企业内网 OA 客户端更新说明，请核对文件 SHA-256 校验值。",
                "sha256": hashlib.sha256(b"oa-text").hexdigest(),
                "byte_length": 70,
                "char_length": 27,
                "truncated": False,
                "visible_controls": [],
                "visible_images": [],
            },
            "clipboard_writes": {
                "status": "captured",
                "events": [
                    {
                        "seq": 1,
                        "source_api": "navigator.clipboard.writeText",
                        "trigger_phase": "user_gesture",
                        "payload_text": f"sha256:{spa_sha}",
                        "url_param_overlap": False,
                    }
                ],
            },
            "download_triggers": {
                "status": "captured",
                "events": [
                    {
                        "seq": 1,
                        "channel": "browser_attachment_stream",
                        "mechanism": "http_package_response",
                        "target_url": "https://portal.spa-case.test/oa.apk",
                        "package_kind": "apk",
                        "delivery_verified": True,
                        "attachment_sha256": spa_sha,
                        "attachment_path": f"attachments/packages/{spa_sha}.apk",
                        "unverified_reason": None,
                    },
                    {
                        "seq": 2,
                        "channel": "dom_download_anchor",
                        "mechanism": "anchor_download",
                        "target_url": "https://portal.spa-case.test/oa.mobileconfig",
                        "package_kind": "mobileconfig",
                        "delivery_verified": False,
                        "attachment_sha256": None,
                        "attachment_path": None,
                        "unverified_reason": "package_bytes_not_captured",
                    },
                ],
            },
        },
    )
    oa_item = oa_res["sideload_assessment"]["items"][0]
    assert oa_item["attribution"]["level"] == "L1_DELIVERY_HASH_VERIFIED"
    assert oa_item["primary"]["triggered"] is False
    assert oa_item["review"]["triggered"] is False

    # 3. Legacy handoff lacking all 3 open keys -> backward compatible.
    legacy_dir = tmp_path / "legacy"
    legacy_dir.mkdir()
    legacy_res = _run_case(legacy_dir, {})
    assert legacy_res["state"] == "ok"
    assert legacy_res["sideload_assessment"]["state"] == "evaluated"
    assert legacy_res["sideload_assessment"]["items"][0]["primary"]["triggered"] is False


def test_m4_p0_6_null_fields_in_correlation_and_intake_degrade_cleanly(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """P0-6: JSON null and wrong-type nested fields degrade cleanly without AttributeError."""
    import time

    from fxapk.core import fetch_correlation

    archive_sha = "a" * 64
    sample_sha = "b" * 64
    corr_out = tmp_path / "corr_out"
    corr_out.mkdir()
    res = fetch_correlation.project(
        corr_out,
        {
            "schema_version": "fxfetch.analysis-handoff.v1",
            "state": "completed",
            "har": None,
            "source_archive": {"sha256": archive_sha, "integrity_verified": True},
            "source_manifest": {"attachments": None, "external_packages": None},
            "materials": None,
        },
        [{"id": "web", "state": "ok"}],
        {
            "source_archive_sha256": archive_sha,
            "online": False,
            "runtime_observed": False,
            "items": None,
        },
        archive_sha,
        None,
        time.monotonic() + 30.0,
    )
    assert res["state"] == "insufficient_evidence"

    # Malformed attachments/materials/har nested entries degrade cleanly too.
    res_nested = fetch_correlation.project(
        corr_out,
        {
            "schema_version": "fxfetch.analysis-handoff.v1",
            "state": "completed",
            "har": {"path": "other.har"},
            "source_archive": {"sha256": archive_sha, "integrity_verified": True},
            "source_manifest": {
                "attachments": [{"path": "attachments/x.apk", "sha256": sample_sha, "validation": None}]
            },
            "materials": [{"source": None, "provenance": None}],
        },
        [{"id": "web", "state": "ok"}],
        {"items": None},
        archive_sha,
        None,
        time.monotonic() + 30.0,
    )
    assert res_nested["state"] == "insufficient_evidence"

    # fetch_intake.run with JSON null nested handoff/report objects degrades without crashing.
    apk_bytes = _build_unsigned_zip("com.example.nullcheck")
    archive = tmp_path / "null_src.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("attachments/original.apk", apk_bytes)

    monkeypatch.setattr(fetch_intake, "_resolve_executable", lambda value: value)
    monkeypatch.setattr(fetch_intake, "_default_fxapk", lambda: "synthetic-fxapk")

    def _run_case(case_dir: Path, mutator: Any) -> dict[str, Any]:
        def _exec(command: list[str], prefix: Path, deadline: float) -> dict[str, Any]:
            out_dir = Path(command[command.index("--out") + 1])
            out_dir.mkdir(parents=True)
            if command[1] == "analyze-data":
                shutil.copyfile(archive, out_dir / "source.zip")
                (out_dir / "report").mkdir()
                write_json(out_dir / "report" / "input.json", _high_risk_web_report())
                handoff_doc: dict[str, Any] = {
                    "schema_version": "fxfetch.analysis-handoff.v1",
                    "state": "completed",
                    "source_archive": {
                        "sha256": fetch_intake.file_hash(archive, 10_000_000),
                        "integrity_verified": True,
                    },
                    "source_manifest": {"attachments": [], "external_packages": []},
                    "analysis": {
                        "state": "completed",
                        "reason_code": None,
                        "report": {
                            "sha256": fetch_intake.file_hash(
                                out_dir / "report" / "input.json", 10_000_000
                            ),
                            "load_errors": [],
                        },
                    },
                }
                mutator(handoff_doc, out_dir)
                write_json(out_dir / "analysis.json", handoff_doc)
            return {
                "state": "ok",
                "reason_codes": [],
                "returncode": 0,
                "timed_out": False,
                "process_tree_complete": True,
            }

        monkeypatch.setattr(fetch_intake, "_process", _exec)
        return fetch_intake.run(archive, case_dir / "out")

    r_null_arc = _run_case(tmp_path / "c_arc", lambda h, _d: h.update({"source_archive": None}))
    assert r_null_arc["state"] == "failed"
    assert r_null_arc["reason_code"] == "fetch_handoff_not_verified"

    r_null_rep = _run_case(
        tmp_path / "c_rep", lambda h, _d: h["analysis"].update({"report": None})
    )
    assert r_null_rep["state"] == "failed"
    assert r_null_rep["reason_code"] == "web_report_contract_mismatch"
    assert r_null_rep["stages"][0]["state"] == "failed"

    r_null_man = _run_case(tmp_path / "c_man", lambda h, _d: h.update({"source_manifest": None}))
    assert r_null_man["state"] == "failed"
    assert r_null_man["reason_code"] == "fetch_handoff_not_verified"

    r_null_web_meta = _run_case(
        tmp_path / "c_wmeta",
        lambda h, d: (
            write_json(d / "report" / "input.json", {"analysis_status": "complete", "meta": None}),
            h["analysis"]["report"].update(
                {"sha256": fetch_intake.file_hash(d / "report" / "input.json", 10_000_000)}
            ),
        ),
    )
    assert r_null_web_meta["state"] == "failed"
    assert r_null_web_meta["reason_code"] == "web_report_contract_mismatch"


def test_m4_p0_8_rejects_surrogates_nonfinite_and_deep_json_and_sanitizes_receipt(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """P0-8: lone UTF-16 surrogates, nonfinite floats, and over-depth JSON fail closed; receipts sanitize surrogates."""
    import pytest

    from fxapk.core.offline_review.common import json_value

    with pytest.raises(ValueError, match="invalid_json"):
        json_value(b'{"msg": "bad\\ud800value"}')
    with pytest.raises(ValueError, match="invalid_json"):
        json_value(b'{"\\ud800": "val"}')
    with pytest.raises(ValueError):
        json_value(b'{"num": 1e500}')
    with pytest.raises(ValueError, match="invalid_json"):
        json_value(("[" * 65 + "1" + "]" * 65).encode("utf-8"))

    runner = CliRunner()
    web_good = tmp_path / "web_good.json"
    apk_good = tmp_path / "apk_good.json"
    web_good.write_text(json.dumps(_high_risk_web_report()), encoding="utf-8")
    apk_good.write_text(
        json.dumps(_shell_apk_report(sample_sha256="4" * 64)), encoding="utf-8"
    )

    surr_web = tmp_path / "web_surr.json"
    surr_web.write_bytes(b'{"analysis_status": "complete", "meta": {"online": false, "bad": "\\ud800"}}')
    res_surr = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(surr_web),
            "--apk-report",
            str(apk_good),
            "--out",
            str(tmp_path / "out_surr.json"),
        ],
    )
    assert res_surr.exit_code == 2
    assert res_surr.stderr.strip() == "error: web_report_invalid"

    # Serialization guard emits output_serialization_failed on lone surrogates and leaves no output file.
    from fxapk.core import sideload_correlator

    orig_assess = sideload_correlator.assess_sideload

    def _assess_with_surrogate(*args: Any, **kwargs: Any) -> dict[str, Any]:
        item = orig_assess(*args, **kwargs)
        item["surrogate_payload"] = "\ud800"
        return item

    monkeypatch.setattr(sideload_correlator, "assess_sideload", _assess_with_surrogate)
    out_ser = tmp_path / "out_ser.json"
    res_ser = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(web_good),
            "--apk-report",
            str(apk_good),
            "--out",
            str(out_ser),
        ],
    )
    assert res_ser.exit_code == 2
    assert res_ser.stderr.strip() == "error: output_serialization_failed"
    assert not out_ser.exists()
    monkeypatch.undo()

    # fetch_intake sanitizes lone surrogates before write_json persists receipts and assessments.
    apk_bytes = _build_unsigned_zip("com.example.surrogate")
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()
    surr_dir = tmp_path / "surr_proj"
    (surr_dir / "package-001").mkdir(parents=True)
    (surr_dir / "package-001" / "original.apk").write_bytes(apk_bytes)
    sa_sanitized = fetch_intake._project_sideload_assessment(
        output=surr_dir,
        handoff={
            "schema_version": "fxfetch.analysis-handoff.v1",
            "state": "completed",
            "source_archive": {"sha256": "a" * 64, "integrity_verified": True},
            "analysis": {"state": "completed"},
        },
        web_report=_high_risk_web_report(),
        stage_apk_reports={
            "package-001": {
                "schema_version": "1.2",
                "package_name": "com.bad\ud800.app",
                "analysis_status": "complete",
                "meta": {
                    "package_name": "com.bad\ud800.app",
                    "sample_sha256": apk_sha,
                    "online": False,
                },
                "endpoints": [],
                "leads": [],
                "findings": [],
            }
        },
        stages=[
            {
                "id": "package-001",
                "package_kind": "apk",
                "json_report_path": "package-001/report/original.json",
                "analysis_status": "complete",
                "sha256": apk_sha,
            }
        ],
        source_sha256="a" * 64,
        deadline=10**12,
    )
    assert sa_sanitized["items"][0]["package_name"] == "com.bad.app"
    write_json(surr_dir / "sideload.json", sa_sanitized)
    assert (surr_dir / "sideload.json").is_file()
    assert fetch_intake._sanitize_json_tree({"k\ud800": ["v\udfff"]}) == {"k": ["v"]}


def test_m4_p1_8_pipeline_sample_sha_and_sideload_cli_report_contracts(
    tmp_path: Path,
) -> None:
    """P1-8: pipeline records valid ctx.sample_sha256; sideload CLI enforces strict report & baseline contracts."""
    from dataclasses import dataclass, field

    from fxapk.core import pipeline
    from fxapk.core.context import AnalysisConfig

    @dataclass
    class _MinimalCtx:
        package_name: str = "com.example.p18"
        platform: str = "android"
        sample_sha256: str | None = "c" * 64
        config: AnalysisConfig = field(default_factory=lambda: AnalysisConfig(online=False))
        decompiled: bool = False
        axml: None = None
        dex_bytes: bytes = b""
        dex_data: bytes = b""

        def get_manifest_tree(self) -> None:
            return None

    state_valid = pipeline._init_pipeline_state(_MinimalCtx(sample_sha256="c" * 64), AnalysisConfig(online=False))
    assert state_valid.meta["sample_sha256"] == "c" * 64

    for bad_sha in ("", None, "NOT_HEX", "A" * 64, "c" * 63):
        state_empty = pipeline._init_pipeline_state(
            _MinimalCtx(sample_sha256=bad_sha), AnalysisConfig(online=False)
        )
        assert "sample_sha256" not in state_empty.meta

    runner = CliRunner()
    valid_web = tmp_path / "web_valid.json"
    valid_apk = tmp_path / "apk_valid.json"
    valid_web.write_text(json.dumps(_high_risk_web_report()), encoding="utf-8")
    valid_apk.write_text(json.dumps(_shell_apk_report(sample_sha256="5" * 64)), encoding="utf-8")

    # Duplicate keys in web_report and apk_report fail closed.
    dup_web = tmp_path / "dup_web.json"
    dup_web.write_text(
        '{"analysis_status":"complete","analysis_status":"complete","meta":{"online":false}}',
        encoding="utf-8",
    )
    res_dw = runner.invoke(
        app,
        ["recognize", "sideload", "--web-report", str(dup_web), "--apk-report", str(valid_apk), "--out", str(tmp_path / "dw.json")],
    )
    assert res_dw.exit_code == 2 and res_dw.stderr.strip() == "error: web_report_invalid"

    dup_apk = tmp_path / "dup_apk.json"
    dup_apk.write_text(
        '{"analysis_status":"complete","analysis_status":"complete","meta":{"online":false,"sample_sha256":"' + ("5" * 64) + '"}}',
        encoding="utf-8",
    )
    res_da = runner.invoke(
        app,
        ["recognize", "sideload", "--web-report", str(valid_web), "--apk-report", str(dup_apk), "--out", str(tmp_path / "da.json")],
    )
    assert res_da.exit_code == 2 and res_da.stderr.strip() == "error: apk_report_invalid"

    # Reject online=True, analysis_status="failed", input_changed=True, and malformed sample_sha256.
    for mut in (
        {"meta": {"online": True}, "analysis_status": "complete"},
        {"meta": {"online": False}, "analysis_status": "failed"},
        {"meta": {"online": False, "input_changed": True}, "analysis_status": "complete"},
    ):
        bad_w = tmp_path / "bad_w.json"
        bad_w.write_text(json.dumps(mut), encoding="utf-8")
        r = runner.invoke(
            app,
            ["recognize", "sideload", "--web-report", str(bad_w), "--apk-report", str(valid_apk), "--out", str(tmp_path / f"bw_{hash(json.dumps(mut))}.json")],
        )
        assert r.exit_code == 2 and r.stderr.strip() == "error: web_report_invalid"

    bad_a = tmp_path / "bad_a.json"
    bad_a.write_text(
        json.dumps({"analysis_status": "complete", "meta": {"online": False, "sample_sha256": "invalid-sha"}}),
        encoding="utf-8",
    )
    res_ba = runner.invoke(
        app,
        ["recognize", "sideload", "--web-report", str(valid_web), "--apk-report", str(bad_a), "--out", str(tmp_path / "ba.json")],
    )
    assert res_ba.exit_code == 2 and res_ba.stderr.strip() == "error: apk_report_invalid"

    # --signer-baseline without --apk fails closed upfront.
    baseline_file = tmp_path / "bl.json"
    baseline_file.write_text("{}", encoding="utf-8")
    res_bl = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(valid_web),
            "--apk-report",
            str(valid_apk),
            "--signer-baseline",
            str(baseline_file),
            "--out",
            str(tmp_path / "bl_out.json"),
        ],
    )
    assert res_bl.exit_code == 2 and res_bl.stderr.strip() == "error: signer_baseline_requires_apk"

    # Verified dual-signer --apk with single-pin --signer-baseline preserves static_cert_review_reason.
    k1, c1, sha1 = _make_key_and_cert(kind="rsa", common_name="Signer One")
    k2, c2, _sha2 = _make_key_and_cert(kind="ecdsa", common_name="Signer Two")
    dual_bytes = _build_custom_v2_apk(
        _build_unsigned_zip("com.example.protected.app"),
        [{"key": k1, "cert_der": c1, "algos": [0x0101]}, {"key": k2, "cert_der": c2, "algos": [0x0201]}],
    )
    dual_sha = hashlib.sha256(dual_bytes).hexdigest()
    dual_apk_path = tmp_path / "protected_dual.apk"
    dual_apk_path.write_bytes(dual_bytes)
    dual_apk_rep = tmp_path / "protected_dual_rep.json"
    dual_apk_rep.write_text(
        json.dumps(
            _shell_apk_report(
                sample_sha256=dual_sha,
                package_name="com.example.protected.app",
                debug_cert=False,
            )
        ),
        encoding="utf-8",
    )
    sealed_bl = tmp_path / "sealed_bl.json"
    sealed_bl.write_bytes(
        seal_trusted_signer_baseline(
            {
                "schema_version": TRUSTED_BASELINE_SCHEMA,
                "model_scope": MODEL_SCOPE_POLICY,
                "entries": [
                    {
                        "vendor_id": "protected_vendor",
                        "display_name": "Protected Vendor",
                        "package_names": ["com.example.protected.app"],
                        "package_prefixes": [],
                        "trusted_cert_sha256s": [sha1],
                        "verification_status": "verified_signer_pin",
                    }
                ],
            }
        )
    )
    out_reason = tmp_path / "out_reason.json"
    res_reason = runner.invoke(
        app,
        [
            "recognize",
            "sideload",
            "--web-report",
            str(valid_web),
            "--apk-report",
            str(dual_apk_rep),
            "--apk",
            str(dual_apk_path),
            "--signer-baseline",
            str(sealed_bl),
            "--out",
            str(out_reason),
        ],
    )
    assert res_reason.exit_code == 0, res_reason.stderr
    reason_doc = json.loads(out_reason.read_text(encoding="utf-8"))
    assert (
        reason_doc["items"][0]["exemption"]["static_cert_review_reason"]
        == "partial_multi_signer_pin_mismatch"
    )


def test_m4_p1_9_intake_isolation_starvation_env_and_reanalysis_bounds(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """P1-9: non-APK/invalid entries cannot starve valid APKs; per-package faults isolate cleanly; reanalysis bounds & env hold."""
    import time

    from fxapk.commands import reanalysis_cli
    from fxapk.core.proctree import OwnedRun

    # A. Proxy env stripping + PYTHONUTF8=1 in _process.
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:8080")
    monkeypatch.setenv("https_proxy", "http://proxy.invalid:8443")
    monkeypatch.setenv("ALL_PROXY", "socks5://proxy.invalid:1080")
    monkeypatch.setenv("no_proxy", "*")
    captured_envs: list[dict[str, str]] = []

    def _mock_run_owned(command: list[str], **kwargs: Any) -> OwnedRun:
        captured_envs.append(dict(kwargs["env"]))
        return OwnedRun(0, "", "", False, True, True, False, ())

    monkeypatch.setattr(fetch_intake, "run_owned", _mock_run_owned)
    fetch_intake._process(["synthetic"], tmp_path / "proc_env", time.monotonic() + 10.0)
    assert captured_envs[0]["FXAPK_NO_DEVICE_PROBE"] == "1"
    assert captured_envs[0]["PYTHONUTF8"] == "1"
    for pvar in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        assert pvar not in captured_envs[0]
    monkeypatch.undo()

    # B. 10 leading .ipa/failed items + 1 malformed manifest entry do NOT starve trailing valid APK.
    good_apk = _build_unsigned_zip("com.example.trailing")
    good_sha = hashlib.sha256(good_apk).hexdigest()
    leading_pkgs: list[dict[str, Any]] = [
        {
            "kind": "package",
            "package_kind": "ipa",
            "path": f"attachments/app_{i}.ipa",
            "sha256": f"{i:064x}",
            "size": 100,
            "complete": True,
            "validation": {"status": "passed", "reason_code": None},
        }
        for i in range(9)
    ]
    leading_pkgs.append(
        {
            "kind": "package",
            "package_kind": "apk",
            "path": "attachments/bad_size.apk",
            "sha256": "6" * 64,
            "size": -5,
            "complete": True,
            "validation": {"status": "passed", "reason_code": None},
        }
    )
    leading_pkgs.append(
        {
            "kind": "package",
            "package_kind": "apk",
            "path": "attachments/valid_trailing.apk",
            "sha256": good_sha,
            "size": len(good_apk),
            "complete": True,
            "validation": {"status": "passed", "reason_code": None},
        }
    )
    starve_dir = tmp_path / "starve_test"
    starve_dir.mkdir()
    archive = starve_dir / "source.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        for pkg in leading_pkgs:
            bundle.writestr(pkg["path"], good_apk if pkg["sha256"] == good_sha else b"stub")

    monkeypatch.setattr(fetch_intake, "_resolve_executable", lambda value: value)
    monkeypatch.setattr(fetch_intake, "_default_fxapk", lambda: "synthetic-fxapk")

    def _exec_starve(command: list[str], prefix: Path, deadline: float) -> dict[str, Any]:
        out_dir = Path(command[command.index("--out") + 1])
        out_dir.mkdir(parents=True)
        if command[1] == "analyze-data":
            shutil.copyfile(archive, out_dir / "source.zip")
            (out_dir / "report").mkdir()
            write_json(out_dir / "report" / "input.json", _high_risk_web_report())
            write_json(
                out_dir / "analysis.json",
                {
                    "schema_version": "fxfetch.analysis-handoff.v1",
                    "state": "completed",
                    "source_archive": {
                        "sha256": fetch_intake.file_hash(archive, 10_000_000),
                        "integrity_verified": True,
                    },
                    "source_manifest": {"attachments": leading_pkgs, "external_packages": []},
                    "analysis": {
                        "state": "completed",
                        "reason_code": None,
                        "report": {
                            "sha256": fetch_intake.file_hash(
                                out_dir / "report" / "input.json", 10_000_000
                            ),
                            "load_errors": [],
                        },
                    },
                },
            )
        else:
            write_json(out_dir / "original.json", _shell_apk_report(sample_sha256=good_sha))
            (out_dir / "original.html").write_text("<html>ok</html>", encoding="utf-8")
        return {
            "state": "ok",
            "reason_codes": [],
            "returncode": 0,
            "timed_out": False,
            "process_tree_complete": True,
        }

    monkeypatch.setattr(fetch_intake, "_process", _exec_starve)
    receipt = fetch_intake.run(archive, starve_dir / "out")
    sa = receipt["sideload_assessment"]
    assert sa["state"] == "evaluated"
    assert sa["summary"]["primary_candidates"] == 1
    assert sa["items"][0]["sample_sha256"] == good_sha
    bad_stage = next(s for s in receipt["stages"] if s["id"] == "package-010")
    assert bad_stage["state"] == "failed" and bad_stage["reason_codes"] == ["package_manifest_invalid"]

    # C. Per-APK failure inside _project_sideload_assessment isolates sibling APK cleanly.
    iso_dir = tmp_path / "iso_proj"
    iso_dir.mkdir()
    apk2_bytes = _build_unsigned_zip("com.example.sibling2")
    apk2_sha = hashlib.sha256(apk2_bytes).hexdigest()
    (iso_dir / "package-001").mkdir()
    (iso_dir / "package-002").mkdir()
    # package-001/original.apk intentionally missing while package-002/original.apk exists.
    (iso_dir / "package-002" / "original.apk").write_bytes(apk2_bytes)
    iso_sa = fetch_intake._project_sideload_assessment(
        output=iso_dir,
        handoff={"schema_version": "fxfetch.analysis-handoff.v1", "state": "completed", "source_archive": {"sha256": "a" * 64, "integrity_verified": True}, "analysis": {"state": "completed"}},
        web_report=_high_risk_web_report(),
        stage_apk_reports={
            "package-001": _shell_apk_report(sample_sha256=good_sha),
            "package-002": _shell_apk_report(sample_sha256=apk2_sha, package_name="com.example.sibling2"),
        },
        stages=[
            {"id": "package-001", "package_kind": "apk", "json_report_path": "p1/r.json", "analysis_status": "complete", "sha256": good_sha},
            {"id": "package-002", "package_kind": "apk", "json_report_path": "p2/r.json", "analysis_status": "complete", "sha256": apk2_sha},
        ],
        source_sha256="a" * 64,
        deadline=time.monotonic() + 30.0,
    )
    assert iso_sa["state"] == "degraded"
    assert "apk_stage_missing" in iso_sa["reason_codes"]
    assert len(iso_sa["items"]) == 1 and iso_sa["items"][0]["stage_id"] == "package-002"

    # D. reanalysis_cli bounded lines, nonfinite sort key, and opaque errors without path leaks.
    import pytest

    with pytest.raises(ValueError, match="not finite"):
        reanalysis_cli._sort_key(
            {
                "priority": {"class": "high", "expected_information_gain": float("nan")},
                "dedupe_key": "d",
                "request_id": "r",
            }
        )

    runner = CliRunner()
    secret_dir = tmp_path / "reanalysis-secret-sentinel"
    secret_dir.mkdir()
    over_lines_ledger = secret_dir / "overlines.jsonl"
    over_lines_ledger.write_text('{"x":1}\n' * (reanalysis_cli._LEDGER_MAX_LINES + 1), encoding="utf-8")
    res_lines = runner.invoke(
        app,
        ["recognize", "reanalysis", str(over_lines_ledger), "--out", str(tmp_path / "re_out.jsonl")],
    )
    assert res_lines.exit_code == 2
    assert res_lines.stderr.strip() == "error: invalid_ledger"
    assert "reanalysis-secret-sentinel" not in res_lines.stdout + res_lines.stderr


def test_m4_p2_5_windows_reparse_point_rejected_in_all_clis_and_intake(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """P2-5: Windows NTFS reparse point (0x400) on target or ancestor fails closed."""
    import stat as _stat
    from types import SimpleNamespace

    import pytest

    from fxapk.core import bounded_io
    from fxapk.core.sideload_trust import MODEL_SCOPE_POLICY, TRUSTED_BASELINE_SCHEMA

    reparse_dir = tmp_path / "reparse_parent"
    reparse_dir.mkdir()
    real_target = reparse_dir / "file.json"
    real_target.write_text('{"analysis_status":"complete","meta":{"online":false}}', encoding="utf-8")
    apk_bytes = _build_unsigned_zip("com.example.reparse")
    apk_path = reparse_dir / "sample.apk"
    apk_path.write_bytes(apk_bytes)
    apk_rep = tmp_path / "apk_rep.json"
    apk_rep.write_text(
        json.dumps(_shell_apk_report(sample_sha256=hashlib.sha256(apk_bytes).hexdigest())),
        encoding="utf-8",
    )

    real_os_lstat = bounded_io.os.lstat
    real_path_lstat = Path.lstat

    def _fake_os_lstat(p: Any, *args: Any, **kwargs: Any) -> Any:
        st = real_os_lstat(p, *args, **kwargs)
        if Path(p) == reparse_dir:
            return SimpleNamespace(st_mode=_stat.S_IFDIR | 0o755, st_size=st.st_size, st_file_attributes=0x400)
        return st

    monkeypatch.setattr(bounded_io.os, "lstat", _fake_os_lstat)
    runner = CliRunner()

    # 1. sideload_cli rejects reparse ancestor on input and --out.
    res_in = runner.invoke(
        app,
        ["recognize", "sideload", "--web-report", str(real_target), "--apk-report", str(apk_rep), "--out", str(tmp_path / "out_rep.json")],
    )
    assert res_in.exit_code == 2 and res_in.stderr.strip() == "error: web_report_invalid"

    res_out = runner.invoke(
        app,
        ["recognize", "sideload", "--web-report", str(apk_rep), "--apk-report", str(apk_rep), "--out", str(reparse_dir / "new.json")],
    )
    assert res_out.exit_code == 2 and res_out.stderr.strip() == "error: output_unsafe_symlink"

    # 2. fetch_intake rejects reparse ancestor in file_hash and baseline read.
    with pytest.raises(ValueError, match="input_unsafe_link"):
        fetch_intake.file_hash(apk_path, 10_000_000)

    bl = reparse_dir / "baseline.json"
    bl.write_bytes(seal_trusted_signer_baseline({"schema_version": TRUSTED_BASELINE_SCHEMA, "model_scope": MODEL_SCOPE_POLICY, "entries": []}))
    with pytest.raises(ValueError, match="signer_baseline_unsafe_symlink"):
        fetch_intake._read_regular_baseline_bytes(bl, 65536)

    # 3. reanalysis_cli rejects reparse ancestor on ledger, --out, and --ledger-out.
    res_re = runner.invoke(
        app,
        ["recognize", "reanalysis", str(real_target), "--out", str(tmp_path / "re_new.jsonl")],
    )
    assert res_re.exit_code == 2 and res_re.stderr.strip() == "error: invalid_ledger"

    # Also test Path.lstat monkeypatch on target file itself.
    monkeypatch.undo()
    reparse_leaf = tmp_path / "leaf.apk"
    reparse_leaf.write_bytes(apk_bytes)

    def _fake_path_lstat(self: Path, *args: Any, **kwargs: Any) -> Any:
        st = real_path_lstat(self, *args, **kwargs)
        if self == reparse_leaf:
            return SimpleNamespace(st_mode=_stat.S_IFREG | 0o644, st_size=st.st_size, st_file_attributes=0x400)
        return st

    monkeypatch.setattr(Path, "lstat", _fake_path_lstat)
    assert bounded_io.has_unsafe_link_in_chain(reparse_leaf) is True
    res_re_out = runner.invoke(
        app,
        ["recognize", "reanalysis", str(apk_rep), "--out", str(reparse_leaf)],
    )
    assert res_re_out.exit_code == 2 and res_re_out.stderr.strip() == "error: output_unsafe_symlink"


def test_m4_p2_6_bad_baseline_cli_exit_5_and_index_html_escaped_summary(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """P2-6: explicit broken --sideload-signer-baseline exits 5 (partial) and index.html renders escaped summary."""
    apk_bytes = _build_unsigned_zip("com.example.p26")
    apk_sha = hashlib.sha256(apk_bytes).hexdigest()
    bad_baseline = tmp_path / "corrupt-baseline.json"
    bad_baseline.write_text('{"corrupt": true}', encoding="utf-8")

    archive = _fake_intake_setup(
        tmp_path,
        monkeypatch,
        package_bytes=apk_bytes,
        web_report_payload=_high_risk_web_report(),
        apk_report_payload=_shell_apk_report(sample_sha256=apk_sha),
    )
    out_dir = tmp_path / "cli-bad-bl-out"
    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "intake-fetch",
            str(archive),
            "--out",
            str(out_dir),
            "--sideload-signer-baseline",
            str(bad_baseline),
        ],
    )
    assert res.exit_code == 5, res.stdout + res.stderr
    persisted = json.loads((out_dir / "intake.json").read_text(encoding="utf-8"))
    assert persisted["state"] == "partial"
    assert persisted["sideload_assessment"]["state"] == "failed"

    index_html = (out_dir / "index.html").read_text(encoding="utf-8")
    assert "sideload_assessment" in index_html
    assert "noncanonical_bytes" in index_html

    # Untrusted HTML metacharacters inside sideload_assessment summary are HTML-escaped.
    xss_dir = tmp_path / "xss_dir"
    xss_dir.mkdir()
    fetch_intake._index(
        xss_dir,
        {
            "state": "ok",
            "stages": [{"id": "web", "state": "ok", "reason_codes": []}],
            "sideload_assessment": {
                "state": "<script>alert(1)</script>",
                "summary": {
                    "evaluated_packages": 1,
                    "exempted_packages": 0,
                    "primary_candidates": 1,
                    "review_only_candidates": 0,
                },
                "reason_codes": ['<img src=x onerror="bad">'],
            },
        },
    )
    escaped_html = (xss_dir / "index.html").read_text(encoding="utf-8")
    assert "<script>" not in escaped_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in escaped_html
    assert "&lt;img src=x onerror=" in escaped_html

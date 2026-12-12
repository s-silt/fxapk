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
    assert receipt["state"] == "ok"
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

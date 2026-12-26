"""Inert synthetic tests for offline subpoena-return chain, CLI, letters, and actionability."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.core import origin_check
from fxapk.core.integrity import sha256_hex
from fxapk.core.provider_review import assess_evidenced_actionability
from fxapk.core.subpoena_return import (
    CHAIN_META_KEY,
    SCHEMA_VERSION,
    SubpoenaReturnError,
    SubpoenaReturnErrorCode,
    apply_subpoena_return,
    confirmed_pending_hops,
    ingest_subpoena_return,
    project_subpoena_chain,
)
from fxapk.report import letters

runner = CliRunner()


@pytest.fixture(scope="module")
def windows_caller_sid() -> str:
    import csv
    import subprocess

    return next(csv.reader([subprocess.check_output(
        ["whoami", "/user", "/fo", "csv", "/nh"], text=True,
    ).strip()]))[1]


@pytest.fixture(autouse=True)
def _protect_windows_output_fixture(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    if os.name != "nt":
        return
    import subprocess

    from fxapk.core.atomic import pin_windows_directory, windows_destination_is_protected

    sid = request.getfixturevalue("windows_caller_sid")
    subprocess.run([
        "icacls", str(tmp_path), "/grant:r", f"*{sid}:(OI)(CI)F", "/inheritance:r",
    ], check=True, capture_output=True)
    with pin_windows_directory(tmp_path, read_control=True) as parent:
        assert windows_destination_is_protected(parent), subprocess.check_output(
            ["icacls", str(tmp_path)],
        ).decode(errors="replace")


def _synthetic_report(*, closure_status: str | None = "partial") -> dict[str, Any]:
    meta: dict[str, Any] = {
        "case_id": "CASE-SYNTH-001",
        "sample_sha256": "a" * 64,
        "tool_version": "2.2.1",
        "ruleset_digest": "b" * 16,
    }
    if closure_status is not None:
        meta["closure"] = {
            "schema_version": "1.0",
            "status": closure_status,
            "targets": [{"kind": "domain", "value": "edge.example.test"}],
            "gaps": [] if closure_status == "complete" else ["edge.example.test: Origin is missing"],
            "next_actions": [],
            "source_summary": {},
        }
    return {
        "schema_version": "1.3",
        "package_name": "com.example.synthetic",
        "meta": meta,
        "endpoints": [
            {
                "kind": "domain",
                "value": "edge.example.test",
                "evidences": [
                    {
                        "source": "dex",
                        "location": "classes.dex",
                        "scope": "case_evidence",
                    }
                ],
                "enrichment": {},
            }
        ],
        "leads": [],
        "findings": [],
        "analyzer_status": [],
    }


def _write_baseline(
    tmp_path: Path, *, closure_status: str | None = "partial", file_ingest: bool = True,
) -> tuple[Path, dict[str, Any], bytes]:
    if file_ingest and sys.platform not in {"linux", "win32"}:
        pytest.skip("secure file ingestion is covered on Linux and Windows")
    report = _synthetic_report(closure_status=closure_status)
    raw = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    path = tmp_path / "baseline_report.json"
    path.write_bytes(raw)
    return path, report, raw


def _write_return_bundle(
    tmp_path: Path,
    report_raw: bytes,
    *,
    source_bytes: bytes = b"synthetic-provider-return-payload\n",
    source_rel: str = "returns/edge_return.txt",
    manifest_overrides: dict[str, Any] | None = None,
    provenance_overrides: dict[str, Any] | None = None,
    hops: list[dict[str, Any]] | None = None,
    manifest_name: str = "return_manifest.json",
) -> tuple[Path, Path, str]:
    source_path = tmp_path / source_rel
    source_path.parent.mkdir(parents=True, exist_ok=True)
    source_path.write_bytes(source_bytes)
    source_sha = sha256_hex(source_bytes)

    provenance: dict[str, Any] = {
        "parent_target_kind": "domain",
        "parent_target_value": "edge.example.test",
        "chain_hop_index": 1,
        "parent_return_id": None,
        "custody_ref": "custody-log-001",
    }
    if provenance_overrides:
        provenance.update(provenance_overrides)

    default_hops: list[dict[str, Any]] = [
        {
            "hop_id": "hop-1",
            "target_kind": "ip",
            "target_value": "198.51.100.42",
            "target_role": "hosting_provider",
            "provider_hint": "Amazon Web Services (AWS)",
            "where_to_request": "Amazon Web Services (AWS)",
            "evidence_to_obtain": [
                "涉案 IP 对应租户实名认证材料及开户时间",
                "涉案时间段访问日志与控制台操作日志",
            ],
            "status": "pending",
            "confirmed": True,
        }
    ]
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "return_id": "ret-001",
        "case_id": "CASE-SYNTH-001",
        "report_sha256": sha256_hex(report_raw),
        "sample_sha256": "a" * 64,
        "scope": "case_evidence",
        "issuing_provider": "Cloudflare",
        "issuing_role": "edge_provider",
        "request_ref": "SUBP-SYNTH-001",
        "received_at": "2026-12-01T08:00:00+00:00",
        "source_file": {
            "path": source_rel,
            "sha256": source_sha,
        },
        "provenance": provenance,
        "hops": default_hops if hops is None else hops,
    }
    if manifest_overrides:
        manifest.update(manifest_overrides)

    manifest_path = tmp_path / manifest_name
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest_path, source_path, source_sha


def test_subpoena_return_public_apis_reject_mismatched_report(tmp_path: Path) -> None:
    from fxapk.core.subpoena_return import (
        SubpoenaReturnError,
        SubpoenaReturnErrorCode,
        apply_subpoena_return,
        verify_subpoena_return,
    )

    _, report, report_raw = _write_baseline(tmp_path, file_ingest=False)
    modified_report = report.copy()
    modified_report["note"] = "Synthetic report binding check"

    for public_api in (verify_subpoena_return, apply_subpoena_return):
        with pytest.raises(SubpoenaReturnError) as exc_info:
            public_api(modified_report, report_raw, {}, manifest_dir=tmp_path)
        assert exc_info.value.code == SubpoenaReturnErrorCode.INVALID_REPORT, public_api.__name__


def test_unsupported_platform_refuses_before_file_io(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.core import subpoena_return

    report = tmp_path / "unopened-report.json"
    manifest = tmp_path / "unopened-manifest.json"
    out = tmp_path / "must-not-exist.json"

    def unexpected_file_io(*args: object, **kwargs: object) -> None:
        pytest.fail("unsupported ingestion reached the file-I/O implementation")

    cli_paths = {os.path.normcase(str(path)) for path in (report, manifest, out)}
    original_stat = os.stat

    def check_argument_probe(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if isinstance(path, (os.PathLike, str)):
            assert os.path.normcase(os.fspath(path)) not in cli_paths, "CLI probed a case input before platform gate"
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(subpoena_return, "_ingest_subpoena_return", unexpected_file_io)
    monkeypatch.setattr(subpoena_return.sys, "platform", "darwin")
    with monkeypatch.context() as path_probe:
        path_probe.setattr(os, "stat", check_argument_probe)
        result = runner.invoke(cli.app, ["case", "ingest-return", str(report), str(manifest), "--out", str(out)])
    assert result.exit_code == 2
    assert result.stdout == ""
    assert json.loads(result.stderr) == {
        "status": "unsupported",
        "error_code": "unsupported_platform",
        "message": "secure return ingestion requires Linux or Windows",
        "supported_platforms": ["linux", "win32"],
    }
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(report, manifest, out, fail_on_unverified=False)
    assert caught.value.code is SubpoenaReturnErrorCode.UNSUPPORTED_PLATFORM
    assert not out.exists()


def test_ingest_return_cli_happy_path_and_letters_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from fxapk.core import subpoena_return

    report_path, _report, report_raw = _write_baseline(tmp_path, closure_status="partial")
    manifest_path, _source_path, source_sha = _write_return_bundle(tmp_path, report_raw)
    out_path = tmp_path / "out_report.json"

    pin_key = "pinned_manifest_windows_parent" if os.name == "nt" else "pinned_manifest_fd"
    manifest_pins: list[Any] = []
    verification_pins: list[Any] = []
    real_read = subpoena_return._read_stable_json_object
    real_verify = subpoena_return._verify_subpoena_return_bound

    def record_pin(pins: list[Any], kwargs: dict[str, Any]) -> None:
        pin = kwargs.get(pin_key)
        assert pin is not None
        if os.name != "nt":
            os.fstat(pin)
        pins.append(pin)

    def read_spy(*args: Any, **kwargs: Any) -> Any:
        path = args[0] if args else kwargs.get("path")
        if path is not None and Path(path).resolve() == manifest_path.resolve():
            record_pin(manifest_pins, kwargs)
        return real_read(*args, **kwargs)

    def verify_spy(*args: Any, **kwargs: Any) -> Any:
        record_pin(verification_pins, kwargs)
        return real_verify(*args, **kwargs)

    monkeypatch.setattr(subpoena_return, "_read_stable_json_object", read_spy)
    monkeypatch.setattr(subpoena_return, "_verify_subpoena_return_bound", verify_spy)

    result = runner.invoke(
        cli.app,
        [
            "case",
            "ingest-return",
            str(report_path),
            str(manifest_path),
            "--out",
            str(out_path),
            "--source-sha256",
            source_sha,
        ],
    )

    assert result.exit_code == 0, result.output
    assert len(manifest_pins) == len(verification_pins) == 1
    if os.name == "nt":
        assert manifest_pins[0] is verification_pins[0]
    else:
        assert manifest_pins[0] == verification_pins[0]
    assert report_path.read_bytes() == report_raw
    assert out_path.is_file()

    new_report = json.loads(out_path.read_text(encoding="utf-8"))
    chain = new_report["meta"][CHAIN_META_KEY]
    assert chain["status"] == "pending_hops"
    assert chain["chain_complete"] is False
    assert chain["independently_authenticated"] is True
    assert chain["closure_promoted"] is False
    assert chain["pending_hop_count"] == 1
    assert chain["confirmed_pending_hop_count"] == 1
    assert new_report["meta"]["closure"]["status"] == "partial"

    ret = chain["returns"][0]
    assert ret["locally_verified"] is True
    assert ret["source_bytes_verified"] is True
    assert ret["source_sha256"] == source_sha
    assert len(ret["claims_sha256"]) == 64
    assert ret["trust_status"] == "hash_bound_verified"
    assert ret["independently_authenticated"] is True
    assert ret["claims_bound"] is True
    assert ret["review_only"] is False

    hop = ret["hops"][0]
    assert hop["manifest_confirmed"] is True
    assert hop["confirmed"] is True
    assert hop["claim_bound"] is True
    assert hop["confirmed_pending"] is True
    assert hop["direct_letter_ready"] is True
    assert hop["review_only"] is False
    actionability = hop["evidenced_actionability"]
    assert actionability["actionability"] == "review_required"
    assert "return_not_independently_authenticated" not in actionability["review_gates"]
    assert actionability["ownership_likelihood_scored"] is False

    # Persisted sealed return preserves hash-bound verification and drives next-hop letters.
    projected = project_subpoena_chain(new_report)
    assert projected["status"] == "pending_hops"
    assert projected["chain_complete"] is False
    assert projected["independently_authenticated"] is True
    assert projected["confirmed_pending_hop_count"] == 1
    assert projected["closure_promoted"] is False
    assert projected["review_only"] is False
    assert projected["returns"][0]["hops"][0]["direct_letter_ready"] is True
    assert projected["returns"][0]["hops"][0]["review_only"] is False
    active_hops = confirmed_pending_hops(new_report)
    assert len(active_hops) == 1
    assert active_hops[0]["return_id"] == "ret-001"
    assert active_hops[0]["target_value"] == "198.51.100.42"
    assert active_hops[0]["trust_status"] == "hash_bound_verified"

    drafts = letters.build_letters(new_report)
    assert len(drafts) == 1
    assert drafts[0]["target"] == "198.51.100.42"
    assert drafts[0]["recipient"] == "Amazon Web Services (AWS)"
    assert drafts[0]["subpoena_hop"]["return_id"] == "ret-001"
    assert "hash_bound_verified" in drafts[0]["body_md"] or "已通过哈希绑定核验" in drafts[0]["body_md"] or "哈希绑定核验" in drafts[0]["body_md"]

    written = letters.write_letters(drafts, str(tmp_path / "letters_out"))
    assert len(written) == 2
    assert any(Path(p).name == "index.md" for p in written)


def test_manifest_self_assertion_never_authenticates_or_promotes_closure(tmp_path: Path) -> None:
    report_path, _report, report_raw = _write_baseline(tmp_path, closure_status="complete")
    resolved_hops = [
        {
            "hop_id": "hop-1",
            "target_kind": "ip",
            "target_value": "198.51.100.42",
            "where_to_request": "Example Cloud",
            "evidence_to_obtain": ["租户实名材料"],
            "status": "resolved",
            "confirmed": True,
        }
    ]
    manifest_path, _src, _sha = _write_return_bundle(
        tmp_path,
        report_raw,
        hops=resolved_hops,
        manifest_overrides={
            "authenticated": True,
            "independently_authenticated": True,
            "verified": True,
            "trust_verified": True,
            "provider_signed": True,
            "closure_complete": True,
            "status": "complete",
        },
    )
    out_strict = tmp_path / "out_strict_blocked.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(report_path, manifest_path, out_strict)
    assert caught.value.code is SubpoenaReturnErrorCode.SELF_ASSERTION_REJECTED
    assert not out_strict.exists()

    out_path = tmp_path / "out_no_auth.json"
    summary = ingest_subpoena_return(report_path, manifest_path, out_path, fail_on_unverified=False)

    assert summary["independently_authenticated"] is False
    assert summary["chain_complete"] is False
    assert summary["chain_status"] == "unverified"
    assert summary["closure_promoted"] is False
    assert "independently_authenticated" in summary["manifest_self_assertions_ignored"]
    assert "status=complete" in summary["manifest_self_assertions_ignored"]

    new_report = json.loads(out_path.read_text(encoding="utf-8"))
    assert "self_assertion_rejected" in new_report["meta"][CHAIN_META_KEY]["returns"][0]["issues"]
    assert new_report["meta"]["closure"]["status"] == "partial"
    assert new_report["meta"]["closure"]["subpoena_return_reassessment_required"] is True
    assert any("independent authentication" in item for item in new_report["meta"]["closure"]["gaps"])
    assert any("reassess closure" in item for item in new_report["meta"]["closure"]["next_actions"])


def test_multi_hop_chain_linking_and_duplicate_rejection(tmp_path: Path) -> None:
    report_path, _report, report_raw = _write_baseline(tmp_path, closure_status="partial")
    manifest1, _s1, _sha1 = _write_return_bundle(tmp_path, report_raw, manifest_name="m1.json")
    hop1_out = tmp_path / "report_hop1.json"
    summary1 = ingest_subpoena_return(report_path, manifest1, hop1_out)
    assert summary1["chain_status"] == "pending_hops"
    assert summary1["chain_complete"] is False
    assert summary1["trust_status"] == "hash_bound_verified"
    assert summary1["independently_authenticated"] is True
    assert summary1["confirmed_pending_hop_count"] == 1
    assert summary1["closure_promoted"] is False

    hop1_raw = hop1_out.read_bytes()
    hop1_report = json.loads(hop1_raw.decode("utf-8"))
    assert hop1_report["meta"]["closure"]["status"] == "partial"
    hop1_ret = hop1_report["meta"][CHAIN_META_KEY]["returns"][0]
    assert hop1_ret["locally_verified"] is True
    assert hop1_ret["review_only"] is False
    assert len(hop1_ret["claims_sha256"]) == 64
    projected1 = project_subpoena_chain(hop1_report)
    assert projected1["status"] == "pending_hops"
    assert projected1["review_only"] is False
    assert len(letters.build_letters(hop1_report)) == 1

    # Tampering a persisted return's claims or manually flipping pending -> resolved fails closed!
    tampered = json.loads(hop1_raw.decode("utf-8"))
    tampered["meta"][CHAIN_META_KEY]["returns"][0]["hops"][0]["status"] = "resolved"
    tampered_proj = project_subpoena_chain(tampered)
    assert tampered_proj["status"] == "unverified"
    assert tampered_proj["review_only"] is True
    assert tampered_proj["chain_complete"] is False
    assert confirmed_pending_hops(tampered) == []

    # Verified hop 2 resolves hop 1's pending hop, writes operator & origin, and promotes partial -> complete!
    manifest2, _s2, _sha2 = _write_return_bundle(
        tmp_path,
        hop1_raw,
        source_bytes=b"second-hop-return-bytes\n",
        source_rel="returns/hop2_return.txt",
        manifest_name="m2.json",
        manifest_overrides={
            "return_id": "ret-002",
            "issuing_provider": "Amazon Web Services (AWS)",
            "issuing_role": "hosting_provider",
            "request_ref": "SUBP-SYNTH-002",
            "resolved_operator": {
                "name": "示例实名运营有限公司",
                "entity_id": "91330100MA0000000X",
            },
            "resolved_origin": {
                "kind": "ip",
                "value": "198.51.100.42",
                "hosting_provider": "Amazon Web Services (AWS)",
            },
        },
        provenance_overrides={
            "parent_target_kind": "ip",
            "parent_target_value": "198.51.100.42",
            "chain_hop_index": 2,
            "parent_return_id": "ret-001",
            "parent_hop_id": "hop-1",
            "custody_ref": "custody-log-002",
        },
        hops=[],
    )
    hop2_out = tmp_path / "report_hop2.json"
    summary2 = ingest_subpoena_return(hop1_out, manifest2, hop2_out)
    assert summary2["chain_status"] == "complete"
    assert summary2["chain_complete"] is True
    assert summary2["independently_authenticated"] is True
    assert summary2["confirmed_pending_hop_count"] == 0
    assert summary2["closure_promoted"] is True
    assert hop1_out.read_bytes() == hop1_raw

    hop2_report = json.loads(hop2_out.read_text(encoding="utf-8"))
    chain2 = hop2_report["meta"][CHAIN_META_KEY]
    assert chain2["status"] == "complete"
    assert chain2["chain_complete"] is True
    assert chain2["pending_hop_count"] == 0
    assert chain2["closure_promoted"] is True
    assert chain2["returns"][0]["locally_verified"] is True
    assert chain2["returns"][0]["review_only"] is False
    assert chain2["returns"][0]["hops"][0]["status"] == "resolved"
    assert chain2["returns"][0]["hops"][0]["resolved_by_return_id"] == "ret-002"
    assert hop2_report["meta"]["closure"]["status"] == "complete"
    assert hop2_report["meta"]["closure"]["subpoena_return_reassessment_required"] is False

    # Verified resolved_operator and resolved_origin are projected onto endpoints & leads.
    edge_ep = next(ep for ep in hop2_report["endpoints"] if ep["value"] == "edge.example.test")
    assert edge_ep["enrichment"]["origin"]["confirmed"] is True
    assert edge_ep["enrichment"]["origin"]["ip"] == "198.51.100.42"
    assert edge_ep["enrichment"]["subpoena_operator"]["name"] == "示例实名运营有限公司"
    assert edge_ep["enrichment"]["attribution"]["service_operator"]["name"] == "示例实名运营有限公司"
    assert any(ep["value"] == "198.51.100.42" for ep in hop2_report["endpoints"])
    assert any(ld["value"] == "198.51.100.42" and ld["confidence"] == "HIGH" for ld in hop2_report["leads"])

    # Read-time projection verifies the completed 2-hop chain and returns zero pending hops.
    projected2 = project_subpoena_chain(hop2_report)
    assert projected2["status"] == "complete"
    assert projected2["chain_complete"] is True
    assert projected2["review_only"] is False
    assert confirmed_pending_hops(hop2_report) == []

    # Unrelated remaining closure gap prevents closure promotion even when chain_complete=True.
    gap_report = json.loads(hop1_raw.decode("utf-8"))
    gap_report["meta"]["closure"]["gaps"].append("edge.example.test: BGP announcement is missing")
    gap_raw = json.dumps(gap_report, ensure_ascii=False).encode("utf-8")
    manifest2_gap = json.loads(manifest2.read_text(encoding="utf-8"))
    manifest2_gap["report_sha256"] = sha256_hex(gap_raw)
    gap_applied, gap_summary = apply_subpoena_return(
        gap_report, gap_raw, manifest2_gap, manifest_dir=manifest2.parent
    )
    assert gap_summary["chain_complete"] is True
    assert gap_summary["closure_promoted"] is False
    assert gap_applied["meta"]["closure"]["status"] == "partial"

    # Duplicate return_id (with otherwise valid eligible direct root binding) must fail closed.
    dup_manifest, _sdup, _shadup = _write_return_bundle(
        tmp_path,
        hop1_raw,
        source_bytes=b"duplicate-return-id-bytes\n",
        source_rel="returns/dup_return.txt",
        manifest_name="m_dup.json",
        manifest_overrides={"return_id": "ret-001"},
    )
    dup_out = tmp_path / "report_dup.json"
    with pytest.raises(SubpoenaReturnError) as exc_info:
        ingest_subpoena_return(hop1_out, dup_manifest, dup_out)
    assert exc_info.value.code is SubpoenaReturnErrorCode.DUPLICATE_RETURN_ID
    assert not dup_out.exists()
    assert hop1_out.read_bytes() == hop1_raw


def test_source_bytes_sha256_mismatch_and_path_escape_fail_closed(tmp_path: Path) -> None:
    report_path, _report, report_raw = _write_baseline(tmp_path)
    manifest_path, source_path, _sha = _write_return_bundle(tmp_path, report_raw)
    source_path.write_bytes(b"tampered-local-bytes\n")

    out_path = tmp_path / "never_created.json"
    with pytest.raises(SubpoenaReturnError) as exc_info:
        ingest_subpoena_return(report_path, manifest_path, out_path)
    assert exc_info.value.code is SubpoenaReturnErrorCode.SOURCE_SHA256_MISMATCH
    assert not out_path.exists()

    # Path traversal outside manifest directory fails closed.
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"outside")
    sub = tmp_path / "sub"
    sub.mkdir()
    escape_manifest, _s, _sha2 = _write_return_bundle(
        sub,
        report_raw,
        manifest_overrides={
            "source_file": {"path": "../outside.txt", "sha256": sha256_hex(b"outside")}
        },
    )
    with pytest.raises(SubpoenaReturnError) as exc_escape:
        ingest_subpoena_return(report_path, escape_manifest, out_path)
    assert exc_escape.value.code is SubpoenaReturnErrorCode.SOURCE_PATH_UNSAFE
    assert not out_path.exists()


@pytest.mark.parametrize(
    ("overrides", "prov_overrides", "expected_code"),
    [
        ({"scope": "batch_reference"}, None, SubpoenaReturnErrorCode.SCOPE_NOT_DIRECT),
        ({"scope": " case_evidence "}, None, SubpoenaReturnErrorCode.SCOPE_NOT_DIRECT),
        ({"report_sha256": "0" * 64}, None, SubpoenaReturnErrorCode.REPORT_BINDING_FAILED),
        ({"sample_sha256": "f" * 64}, None, SubpoenaReturnErrorCode.REPORT_BINDING_FAILED),
        ({"case_id": "CASE-OTHER"}, None, SubpoenaReturnErrorCode.REPORT_BINDING_FAILED),
        (
            None,
            {"parent_target_value": "absent.example.invalid"},
            SubpoenaReturnErrorCode.REPORT_BINDING_FAILED,
        ),
        (
            {"received_at": "2026-12-01T08:00:00"},
            None,
            SubpoenaReturnErrorCode.PROVENANCE_INVALID,
        ),
        (
            None,
            {"custody_ref": ""},
            SubpoenaReturnErrorCode.PROVENANCE_INVALID,
        ),
    ],
)
def test_missing_scope_binding_or_provenance_fails_closed(
    tmp_path: Path,
    overrides: dict[str, Any] | None,
    prov_overrides: dict[str, Any] | None,
    expected_code: SubpoenaReturnErrorCode,
) -> None:
    report_path, report, report_raw = _write_baseline(tmp_path, closure_status="partial")
    manifest_path, _src, _sha = _write_return_bundle(
        tmp_path,
        report_raw,
        manifest_overrides=overrides,
        provenance_overrides=prov_overrides,
    )
    out_path = tmp_path / "blocked.json"
    with pytest.raises(SubpoenaReturnError) as exc_info:
        ingest_subpoena_return(report_path, manifest_path, out_path)
    assert exc_info.value.code is expected_code
    assert not out_path.exists()

    # Non-strict recording still fails closed: chain is unverified, 0 letters, no closure promotion.
    manifest_payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    recorded, summary = apply_subpoena_return(
        report,
        report_raw,
        manifest_payload,
        manifest_dir=manifest_path.parent,
        fail_on_unverified=False,
    )
    assert summary["chain_status"] == "unverified"
    assert summary["chain_complete"] is False
    assert summary["confirmed_pending_hop_count"] == 0
    assert recorded["meta"]["closure"]["status"] == "partial"
    assert confirmed_pending_hops(recorded) == []
    assert letters.build_letters(recorded) == []


def test_no_overwrite_alias_or_symlink_output(tmp_path: Path) -> None:
    report_path, _report, report_raw = _write_baseline(tmp_path)
    manifest_path, _src, _sha = _write_return_bundle(tmp_path, report_raw)

    # Pre-existing output file must never be overwritten.
    existing = tmp_path / "existing.json"
    sentinel = b'{"sentinel": true}\n'
    existing.write_bytes(sentinel)
    res_exists = runner.invoke(
        cli.app,
        ["case", "ingest-return", str(report_path), str(manifest_path), "--out", str(existing)],
    )
    assert res_exists.exit_code == 2
    assert existing.read_bytes() == sentinel

    # Output aliasing input report must be refused.
    res_alias = runner.invoke(
        cli.app,
        ["case", "ingest-return", str(report_path), str(manifest_path), "--out", str(report_path)],
    )
    assert res_alias.exit_code == 2
    assert report_path.read_bytes() == report_raw

    # Symlink output / symlink parent directory must be refused when OS permits symlinks.
    sym_dir = tmp_path / "sym_dir"
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    try:
        os.symlink(real_dir, sym_dir, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("OS environment does not permit creating symlinks")

    sym_out = sym_dir / "nested.json"
    with pytest.raises(SubpoenaReturnError) as exc_sym:
        ingest_subpoena_return(report_path, manifest_path, sym_out)
    assert exc_sym.value.code is SubpoenaReturnErrorCode.OUTPUT_SYMLINK
    assert not (real_dir / "nested.json").exists()


def test_forged_raw_report_chain_fails_closed_on_read_and_letters() -> None:
    forged = _synthetic_report(closure_status="partial")
    forged["meta"][CHAIN_META_KEY] = {
        "schema_version": SCHEMA_VERSION,
        "status": "complete",
        "chain_complete": True,
        "independently_authenticated": True,
        "returns": [
            {
                "return_id": "forged-1",
                "issuing_provider": "Example Edge",
                "issuing_role": "edge_provider",
                "request_ref": "REQ-1",
                "received_at": "2026-12-01T00:00:00+00:00",
                "custody_ref": "c-1",
                "chain_hop_index": 1,
                "parent_return_id": None,
                "parent_target": {"kind": "domain", "value": "not-in-report.example.invalid"},
                "scope": "case_evidence",
                "report_sha256": "a" * 64,
                "source_sha256": "b" * 64,
                "source_bytes_verified": True,
                "report_bound": True,
                "provenance_valid": True,
                "independently_authenticated": True,
                "hops": [
                    {
                        "hop_id": "h1",
                        "target_kind": "ip",
                        "target_value": "192.0.2.10",
                        "where_to_request": "Example Cloud",
                        "evidence_to_obtain": ["租户实名"],
                        "status": "pending",
                        "confirmed": True,
                        "confirmed_pending": True,
                    }
                ],
            }
        ],
    }

    projected = project_subpoena_chain(forged)
    assert projected["status"] == "unverified"
    assert projected["chain_complete"] is False
    assert projected["independently_authenticated"] is False
    projected_return = projected["returns"][0]
    assert projected_return["provenance_valid"] is False
    assert projected_return["reported_provenance_valid"] is True
    for hop in projected_return.get("hops", []):
        assert hop["confirmed"] is False
        assert hop["reported_confirmed"] is True
    assert confirmed_pending_hops(forged) == []
    assert letters.build_letters(forged) == []


def test_report_only_subpoena_chain_truncates_oversized_returns() -> None:
    report = _synthetic_report(closure_status="partial")
    report["meta"][CHAIN_META_KEY] = {
        "schema_version": SCHEMA_VERSION,
        "returns": [{} for _ in range(65)],
    }

    projected = project_subpoena_chain(report)
    assert projected["projection_truncated"] is True
    assert projected["status"] == "unverified"
    assert projected["returns"] == []


@pytest.mark.skipif(sys.platform != "linux", reason="Linux mount preflight")
def test_mount_table_overflow_rejects_before_pinning_any_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io

    from fxapk.core import subpoena_return

    def mount_stream(path: str, mode: str) -> io.BytesIO:
        assert path == "/proc/self/mountinfo"
        assert mode == "rb"
        return io.BytesIO(b"x" * (512 * 1024 + 1))

    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("no pathname probes may run after a mount-table overflow")

    monkeypatch.setattr(subpoena_return, "open", mount_stream, raising=False)
    monkeypatch.setattr(subpoena_return, "_open_posix_nofollow_directory", unexpected)
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(tmp_path / "report", tmp_path / "manifest", tmp_path / "out")
    assert caught.value.code is SubpoenaReturnErrorCode.UNSAFE_INPUT_PATH


@pytest.mark.skipif(os.name != "nt", reason="Windows destination ACL")
def test_ingest_rejects_destination_writable_by_other_principals(tmp_path: Path) -> None:
    import subprocess

    path, _, original = _write_baseline(tmp_path)
    manifest, _, _ = _write_return_bundle(tmp_path, original)
    subprocess.run([
        "icacls", str(tmp_path), "/grant", "*S-1-1-0:(M)",
    ], check=True, capture_output=True)
    out = tmp_path / "not-published.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert caught.value.code is SubpoenaReturnErrorCode.OUTPUT_NAMESPACE_UNPROTECTED
    assert not out.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows volume identity")
def test_directory_pin_opens_resolved_device_not_drive_alias(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import ctypes

    from fxapk.core import atomic

    expected_device, _ = atomic.require_direct_windows_drive(tmp_path)
    assert expected_device.startswith(r"\\?\GLOBALROOT\Device\HarddiskVolume")
    real_loader = ctypes.WinDLL
    opened: list[str] = []

    class RootOpen:
        def __init__(self, native: Any) -> None:
            self.native = native

        def __call__(self, name: str, *args: Any) -> Any:
            opened.append(name)
            assert name == expected_device
            self.native.argtypes = self.argtypes
            self.native.restype = self.restype
            return self.native(name, *args)

        argtypes: Any = None
        restype: Any = None

    class KernelView:
        def __init__(self, native: Any) -> None:
            self.native = native
            self.CreateFileW = RootOpen(native.CreateFileW)

        def __getattr__(self, key: str) -> Any:
            return getattr(self.native, key)

    def observe_loader(name: str, **kwargs: Any) -> Any:
        library = real_loader(name, **kwargs)
        return KernelView(library) if name == "kernel32" else library

    monkeypatch.setattr(ctypes, "WinDLL", observe_loader)
    with atomic.pin_windows_directory(tmp_path):
        assert opened == [expected_device]


@pytest.mark.skipif(os.name != "nt", reason="Windows pin share enforcement")
def test_windows_directory_pin_rejects_delete_access(tmp_path: Path) -> None:
    import ctypes
    from ctypes import wintypes

    from fxapk.core.atomic import pin_windows_directory

    sample_dir = tmp_path / "controlled_directory"
    sample_dir.mkdir()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )
    create_file.restype = wintypes.HANDLE
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    close_handle.restype = wintypes.BOOL
    invalid = ctypes.c_void_p(-1).value
    with pin_windows_directory(sample_dir):
        handle = create_file(str(sample_dir), 0x10000, 7, None, 3, 0x02000000, None)
        error = ctypes.get_last_error()
        if handle is not None and handle != invalid:
            close_handle(handle)
            pytest.fail("a directory pin must reject an open requesting DELETE")
        assert error == 32  # ERROR_SHARING_VIOLATION


def test_ingest_refuses_source_handle_with_multiple_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline, _, before = _write_baseline(tmp_path)
    manifest, source, _ = _write_return_bundle(tmp_path, before)
    source_stat = source.stat()
    real_fstat = os.fstat
    checked = False

    def checked_fstat(fd: int) -> os.stat_result:
        nonlocal checked
        metadata = real_fstat(fd)
        if not os.path.samestat(metadata, source_stat):
            return metadata
        checked = True
        fields = list(metadata)
        fields[3] = 2  # stat_result st_nlink
        return os.stat_result(fields)

    monkeypatch.setattr(os, "fstat", checked_fstat)
    output = tmp_path / "unwritten.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(baseline, manifest, output)
    assert checked
    assert caught.value.code is SubpoenaReturnErrorCode.SOURCE_PATH_UNSAFE
    assert not output.exists()
    assert baseline.read_bytes() == before


@pytest.mark.skipif(os.name != "posix", reason="Linux mount namespace boundary")
def test_ingest_rejects_untrusted_mount_before_path_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fxapk.core import subpoena_return

    path, _, before = _write_baseline(tmp_path)
    manifest, _, _ = _write_return_bundle(tmp_path, before)

    def reject_mount(_paths: object) -> None:
        raise OSError("simulated unavailable local namespace")

    def unexpected_probe(_path: Path) -> bool:
        pytest.fail("lexical mount guard must run before pathname checks")

    monkeypatch.setattr(subpoena_return, "_require_posix_local_paths", reject_mount)
    monkeypatch.setattr(subpoena_return, "_open_posix_nofollow_directory", unexpected_probe)
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, tmp_path / "unwritten.json")
    assert caught.value.code is SubpoenaReturnErrorCode.UNSAFE_INPUT_PATH


@pytest.mark.skipif(os.name != "posix", reason="Linux source mount boundary")
def test_posix_lexical_path_normalizes_double_leading_separator() -> None:
    from fxapk.core.subpoena_return import _posix_lexical_absolute

    assert _posix_lexical_absolute(Path("//example/offline/report.json")) == Path("/example/offline/report.json")


@pytest.mark.skipif(os.name != "nt", reason="Windows combined source path budget")
def test_ingest_checks_combined_windows_budget_before_opening_descendants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fxapk.core import atomic

    path, _, before = _write_baseline(tmp_path)
    parts = ["budget_probe"] + ["nested"] * 126 + ["receipt.txt"]
    manifest, _, source_hash = _write_return_bundle(tmp_path, before)
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["source_file"] = {"path": "/".join(parts), "sha256": source_hash}
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    original = atomic._windows_relative_handle

    def no_descendant(parent: int, entry: str, **kwargs: Any) -> int:
        assert entry != "budget_probe", "over-budget source acquired a descendant handle"
        return original(parent, entry, **kwargs)

    monkeypatch.setattr(atomic, "_windows_relative_handle", no_descendant)
    out = tmp_path / "unwritten.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert caught.value.code is SubpoenaReturnErrorCode.SOURCE_PATH_UNSAFE
    assert not out.exists()


@pytest.mark.skipif(os.name != "posix", reason="Linux source mount boundary")
def test_ingest_honors_kernel_confined_source_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno

    from fxapk.core import subpoena_return

    path, _, before = _write_baseline(tmp_path)
    manifest, _, _ = _write_return_bundle(tmp_path, before)
    real_pin = subpoena_return._linux_confined_leaf_pin
    tested = False

    def refuse_unsafe_source(root: int, relative: str, flags: int) -> int:
        nonlocal tested
        if relative == "returns/edge_return.txt":
            tested = True
            raise OSError(errno.EXDEV, "simulated kernel confinement rejection")
        return real_pin(root, relative, flags)

    monkeypatch.setattr(subpoena_return, "_linux_confined_leaf_pin", refuse_unsafe_source)
    out = tmp_path / "unwritten.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert tested
    assert caught.value.code is SubpoenaReturnErrorCode.SOURCE_PATH_UNSAFE
    assert not out.exists()


@pytest.mark.skipif(os.name != "posix", reason="Linux source mount boundary")
def test_ingest_rejects_source_on_different_mount_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fxapk.core import subpoena_return

    path, _, before = _write_baseline(tmp_path)
    manifest, source, _ = _write_return_bundle(tmp_path, before)
    source_stat = source.stat()

    def different_mount(fd: int) -> int:
        return 2 if os.path.samestat(os.fstat(fd), source_stat) else 1

    monkeypatch.setattr(subpoena_return, "_posix_mount_id", different_mount)
    monkeypatch.setattr(subpoena_return, "_require_posix_local_paths", lambda _paths: {1})
    out = tmp_path / "unwritten.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert caught.value.code is SubpoenaReturnErrorCode.SOURCE_PATH_UNSAFE
    assert not out.exists()


def test_rejected_source_is_not_probed_by_output_alias_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fxapk.core import subpoena_return

    path, _, before = _write_baseline(tmp_path)
    manifest, source, _ = _write_return_bundle(tmp_path, before)
    original_alias_check = subpoena_return._paths_alias

    def rejected_source(*_args: object, **_kwargs: object) -> tuple[None, None, SubpoenaReturnErrorCode]:
        return None, None, SubpoenaReturnErrorCode.SOURCE_PATH_UNSAFE

    def track_alias_check(output: Path, candidate: Path) -> bool:
        assert candidate != source, "a refused source must not be probed"
        return original_alias_check(output, candidate)

    monkeypatch.setattr(subpoena_return, "_read_local_source_bytes", rejected_source)
    monkeypatch.setattr(subpoena_return, "_paths_alias", track_alias_check)
    out = tmp_path / "unwritten.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert caught.value.code is SubpoenaReturnErrorCode.SOURCE_PATH_UNSAFE
    assert not out.exists()


@pytest.mark.parametrize(
    ("prior_returns", "prior_hops", "accepted"),
    [(63, 0, True), (64, 0, False), (4, 255, True), (4, 256, False)],
)
def test_ingest_chain_aggregate_budget(
    tmp_path: Path, prior_returns: int, prior_hops: int, accepted: bool
) -> None:
    path, report, _ = _write_baseline(tmp_path)
    report["meta"][CHAIN_META_KEY] = {
        "schema_version": SCHEMA_VERSION,
        "returns": [
            {
                "return_id": f"prior-{index}",
                "hops": [
                    {"hop_id": f"prior-hop-{index}-{hop}"}
                    for hop in range(min(64, max(0, prior_hops - 64 * index)))
                ],
            }
            for index in range(prior_returns)
        ],
    }
    before = json.dumps(report).encode("utf-8")
    path.write_bytes(before)
    manifest, _, _ = _write_return_bundle(tmp_path, before)
    out = tmp_path / "next_report.json"
    if accepted:
        ingest_subpoena_return(path, manifest, out)
        published = json.loads(out.read_bytes())
        assert len(published["meta"][CHAIN_META_KEY]["returns"]) == prior_returns + 1
        assert not project_subpoena_chain(published).get("projection_truncated")
    else:
        with pytest.raises(SubpoenaReturnError) as caught:
            ingest_subpoena_return(path, manifest, out)
        assert caught.value.code is SubpoenaReturnErrorCode.CHAIN_BUDGET_EXCEEDED
        assert not out.exists()
    assert path.read_bytes() == before


@pytest.mark.parametrize("bad_case", [None, "", 123])
def test_ingest_does_not_bind_case_without_matching_baseline(
    tmp_path: Path, bad_case: str | int | None
) -> None:
    path, report, _ = _write_baseline(tmp_path)
    report["meta"]["case_id"] = bad_case
    before = json.dumps(report).encode("utf-8")
    path.write_bytes(before)
    manifest, _, _ = _write_return_bundle(tmp_path, before)
    out = tmp_path / "case_review.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert caught.value.code is SubpoenaReturnErrorCode.REPORT_BINDING_FAILED
    assert not out.exists()
    ingest_subpoena_return(path, manifest, out, fail_on_unverified=False)
    (receipt,) = json.loads(out.read_bytes())["meta"][CHAIN_META_KEY]["returns"]
    assert receipt["case_binding"] == "unbound"
    assert receipt["locally_verified"] is False


@pytest.mark.skipif(os.name != "posix", reason="Linux output directory permission boundary")
def test_ingest_requires_protected_output_namespace(tmp_path: Path) -> None:
    path, _, before = _write_baseline(tmp_path)
    manifest, _, _ = _write_return_bundle(tmp_path, before)
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    out = shared / "unwritten.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert caught.value.code is SubpoenaReturnErrorCode.OUTPUT_SYMLINK
    assert not out.exists()
    assert path.read_bytes() == before


@pytest.mark.parametrize("bad_sample", [None, "not-a-hash"])
def test_ingest_does_not_bind_manifest_sample_without_baseline(
    tmp_path: Path, bad_sample: str | None
) -> None:
    path, report, _ = _write_baseline(tmp_path)
    if bad_sample is None:
        del report["meta"]["sample_sha256"]
    else:
        report["meta"]["sample_sha256"] = bad_sample
    before = json.dumps(report).encode("utf-8")
    path.write_bytes(before)
    manifest, _, _ = _write_return_bundle(tmp_path, before)
    out = tmp_path / "review.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert caught.value.code is SubpoenaReturnErrorCode.REPORT_BINDING_FAILED
    assert not out.exists()
    ingest_subpoena_return(path, manifest, out, fail_on_unverified=False)
    (receipt,) = json.loads(out.read_bytes())["meta"][CHAIN_META_KEY]["returns"]
    assert receipt["sample_sha256"] is None
    assert receipt["sample_binding"] == "unbound"
    assert receipt["locally_verified"] is False


@pytest.mark.parametrize(
    ("kind", "value"), [("domain", "edge.example.test"), ("ip", "198.51.100.42")]
)
def test_strict_ingest_admits_well_formed_hop(tmp_path: Path, kind: str, value: str) -> None:
    path, _, before = _write_baseline(tmp_path)
    manifest, _, _ = _write_return_bundle(
        tmp_path, before,
        hops=[{"target_kind": kind, "target_value": value, "status": "pending"}],
    )
    out = tmp_path / "accepted.json"
    ingest_subpoena_return(path, manifest, out)
    (receipt,) = json.loads(out.read_bytes())["meta"][CHAIN_META_KEY]["returns"]
    assert receipt["locally_verified"] is True
    assert receipt["hops"][0]["status"] == "pending"


def test_public_return_apis_refuse_over_budget_manifest_before_source_io(tmp_path: Path) -> None:
    from fxapk.core.subpoena_return import MAX_MANIFEST_BYTES, verify_subpoena_return

    _, report, before = _write_baseline(tmp_path, file_ingest=False)
    manifest = {"note": "x" * (MAX_MANIFEST_BYTES + 1)}
    for call in (verify_subpoena_return, apply_subpoena_return):
        with pytest.raises(SubpoenaReturnError) as caught:
            call(report, before, manifest, manifest_dir=tmp_path)
        assert caught.value.code is SubpoenaReturnErrorCode.INVALID_MANIFEST


@pytest.mark.parametrize(
    "bad_hops",
    [
        {},
        [None],
        [{"target_kind": "ip", "target_value": "edge.example.test", "status": "pending"}],
        [{"target_kind": "domain", "target_value": "edge.example.test", "status": "unknown"}],
    ],
)
def test_ingest_malformed_hop_shape_is_never_verified(tmp_path: Path, bad_hops: Any) -> None:
    path, _, before = _write_baseline(tmp_path)
    manifest, _, _ = _write_return_bundle(tmp_path, before, manifest_overrides={"hops": bad_hops})
    out = tmp_path / "review.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert caught.value.code is SubpoenaReturnErrorCode.INVALID_MANIFEST
    assert not out.exists()
    ingest_subpoena_return(path, manifest, out, fail_on_unverified=False)
    (receipt,) = json.loads(out.read_bytes())["meta"][CHAIN_META_KEY]["returns"]
    assert receipt["locally_verified"] is False
    assert "invalid_manifest" in receipt["issues"]


@pytest.mark.parametrize("stored", [None, {}, {"returns": {}}, {"returns": [True]}])
def test_ingestion_rejects_malformed_history_before_reading_source(
    stored: object, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fxapk.core import subpoena_return

    path, report, _ = _write_baseline(tmp_path)
    report["meta"][CHAIN_META_KEY] = stored
    original = json.dumps(report).encode("utf-8")
    path.write_bytes(original)
    manifest, _, _ = _write_return_bundle(tmp_path, original)

    def unexpected_source(*args: Any, **kwargs: Any) -> None:
        pytest.fail("malformed existing history must not reach source I/O")

    monkeypatch.setattr(subpoena_return, "_read_and_hash_local_source", unexpected_source)
    out = tmp_path / "unwritten.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert caught.value.code is SubpoenaReturnErrorCode.INVALID_REPORT
    assert path.read_bytes() == original
    assert not out.exists()
    assert project_subpoena_chain(report)["status"] == "unverified"
    assert project_subpoena_chain(report)["projection_malformed"] is True


def test_projection_refuses_stored_single_return_over_hop_cap() -> None:
    report = _synthetic_report()
    report["meta"][CHAIN_META_KEY] = {"returns": [{"hops": [{"status": "pending"}] * 65}]}
    result = project_subpoena_chain(report)
    assert result["projection_truncated"] is True
    assert result["status"] == "unverified"
    assert result["returns"] == []


def test_review_receipt_preserves_declared_expected_and_observed_digests(tmp_path: Path) -> None:
    path, _, before = _write_baseline(tmp_path)
    manifest, source, declared = _write_return_bundle(tmp_path, before)
    source.write_bytes(b"new synthetic bytes")
    actual = sha256_hex(source.read_bytes())
    expected = sha256_hex(b"separately supplied synthetic digest")
    out = tmp_path / "review_output.json"
    ingest_subpoena_return(path, manifest, out, expected_source_sha256=expected, fail_on_unverified=False)
    (receipt,) = json.loads(out.read_bytes())["meta"][CHAIN_META_KEY]["returns"]
    assert receipt["source_declared_sha256"] == declared
    assert receipt["source_expected_sha256"] == expected
    assert receipt["source_sha256"] == actual
    assert receipt["issues"] == ["source_sha256_mismatch"]
    assert receipt["locally_verified"] is False


def test_case_close_cli_cannot_promote_ingested_review_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fxapk.commands import case

    baseline, _, before = _write_baseline(tmp_path, closure_status="complete")
    manifest, _, _ = _write_return_bundle(tmp_path, before)
    output = tmp_path / "case_review.json"
    ingest_subpoena_return(baseline, manifest, output)

    def simulated_closure(report: Any, _config: Any) -> dict[str, Any]:
        result = {"status": "complete", "gaps": [], "next_actions": []}
        report.meta["closure"] = result
        return result

    monkeypatch.setattr(case, "close_report", simulated_closure)
    result = runner.invoke(cli.app, ["case", "close", str(output), "--offline"])
    assert result.exit_code != 0
    stored = json.loads(output.read_bytes())["meta"]["closure"]
    assert stored["status"] == "partial"
    assert stored["subpoena_return_reassessment_required"] is True


def test_provider_receipt_source_cannot_be_opened_baseline_input(tmp_path: Path) -> None:
    baseline, _, before = _write_baseline(tmp_path)
    manifest, _, _ = _write_return_bundle(
        tmp_path, before,
        manifest_overrides={"source_file": {"path": baseline.name, "sha256": sha256_hex(before)}},
    )
    output = tmp_path / "unwritten.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(baseline, manifest, output)
    assert caught.value.code is SubpoenaReturnErrorCode.SOURCE_PATH_UNSAFE
    assert baseline.read_bytes() == before
    assert not output.exists()


def test_ingest_rejects_over_budget_chain_before_source_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fxapk.core import subpoena_return

    path, report, _ = _write_baseline(tmp_path)
    report["meta"][CHAIN_META_KEY] = {"returns": [{}] * 64}
    before = json.dumps(report).encode("utf-8")
    path.write_bytes(before)
    manifest, _, _ = _write_return_bundle(tmp_path, before)

    def unexpected(*_args: object, **_kwargs: object) -> None:
        pytest.fail("chain budget must precede both source I/O and return-ID indexing")

    monkeypatch.setattr(subpoena_return, "_read_and_hash_local_source", unexpected)
    monkeypatch.setattr(subpoena_return, "_existing_chain_returns", unexpected)
    out = tmp_path / "unwritten.json"
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert caught.value.code is SubpoenaReturnErrorCode.CHAIN_BUDGET_EXCEEDED
    assert not out.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows output DACL")
def test_ingest_refuses_windows_publication_if_acl_does_not_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fxapk.core import atomic

    path, _, before = _write_baseline(tmp_path)
    manifest, _, _ = _write_return_bundle(tmp_path, before)
    out = tmp_path / "unwritten.json"
    original = atomic._windows_private_file_dacl_matches
    observed = []

    def verify_then_reject(handle: int, descriptor: int) -> bool:
        observed.append(original(handle, descriptor))
        return False

    monkeypatch.setattr(atomic, "_windows_private_file_dacl_matches", verify_then_reject)
    with pytest.raises(SubpoenaReturnError) as caught:
        ingest_subpoena_return(path, manifest, out)
    assert caught.value.code is SubpoenaReturnErrorCode.OUTPUT_SYMLINK
    assert observed == [True]
    assert not out.exists()


def test_review_receipt_preserves_failed_baseline_declaration(tmp_path: Path) -> None:
    path, _, before = _write_baseline(tmp_path)
    declared = sha256_hex(b"separate synthetic baseline")
    manifest, _, _ = _write_return_bundle(
        tmp_path, before, manifest_overrides={"report_sha256": declared},
    )
    out = tmp_path / "review_output.json"
    ingest_subpoena_return(path, manifest, out, fail_on_unverified=False)
    (receipt,) = json.loads(out.read_bytes())["meta"][CHAIN_META_KEY]["returns"]
    assert receipt["report_declared_sha256"] == declared
    assert receipt["report_sha256"] == sha256_hex(before)
    assert receipt["locally_verified"] is False
    assert receipt["report_bound"] is False


def test_ingest_records_exact_manifest_digest_and_claims_seal(tmp_path: Path) -> None:
    path, _, before = _write_baseline(tmp_path)
    manifest, _, _ = _write_return_bundle(tmp_path, before)
    manifest.write_bytes(manifest.read_bytes() + b"\n")
    out = tmp_path / "manifest_receipt.json"
    summary = ingest_subpoena_return(path, manifest, out)
    (receipt,) = json.loads(out.read_bytes())["meta"][CHAIN_META_KEY]["returns"]
    assert receipt["manifest_sha256"] == sha256_hex(manifest.read_bytes())
    assert len(receipt["claims_sha256"]) == 64
    assert receipt["trust_status"] == "hash_bound_verified"
    assert receipt["independently_authenticated"] is True
    assert summary["publication_committed"] is True
    assert summary["destination_verified"] is True


def test_evidenced_actionability_keeps_origin_name_review_only() -> None:
    result = assess_evidenced_actionability(
        {
            "kind": "domain",
            "value": "edge.example.test",
            "origin": {"edge_provider": "Cloudflare"},
            "where_to_request": "Cloudflare",
            "evidence_to_obtain": ["Tenant binding record"],
        }
    )
    assert "edge_provider" not in result["observed_roles"]
    assert result["actionability"] != "actionable_draft_ready"
    assert result["automatic_provider_contact"] is False


def test_evidenced_actionability_keeps_unbound_complete_layer_review_only() -> None:
    result = assess_evidenced_actionability(
        {
            "kind": "domain",
            "value": "edge.example.test",
            "layers": {
                "resource_registration": {"status": "complete", "evidence": {"org": "Cloudflare"}},
            },
            "where_to_request": "Cloudflare",
            "evidence_to_obtain": ["Tenant binding record"],
        },
        attribution={
            "target_kind": "domain",
            "target_value": "other.example.test",
            "domain_edge_provider": {"name": "Cloudflare"},
        },
    )
    assert result["actionability"] == "review_required"
    assert "attribution_target_unbound" in result["review_gates"]
    assert result["observed_roles"] == []
    assert "reported_role_hint:resource_holder" in result["signals"]
    assert not any(signal.startswith("observed_role:") for signal in result["signals"])
    assert result["automatic_provider_contact"] is False


def test_evidenced_actionability_ignores_unbound_attribution() -> None:
    result = assess_evidenced_actionability(
        {"kind": "domain", "value": "target.example.test"},
        attribution={
            "target_kind": "domain",
            "target_value": "other.example.test",
            "domain_edge_provider": {"name": "Example Edge"},
        },
    )

    assert not result["observed_roles"]
    assert not any(signal.startswith("observed_role:") for signal in result["signals"])
    assert "attribution_target_unbound" in result["review_gates"]
    assert result["automatic_provider_contact"] is False


def test_evidenced_actionability_is_deterministic_and_not_ownership_likelihood(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    blocked = assess_evidenced_actionability(
        {"kind": "domain", "value": "aliyun:aliyun_access_key=[REDACTED]"}
    )
    assert blocked["actionability"] == "blocked"
    assert blocked["ownership_likelihood_scored"] is False
    assert blocked["operator_identity_asserted"] is False

    empty = assess_evidenced_actionability({"kind": "domain", "value": ""})
    assert empty["actionability"] == "insufficient_evidence"

    monkeypatch.setattr(
        origin_check,
        "storage_address",
        lambda host: (
            {
                "product": "synthetic_oss",
                "bucket": "bkt",
                "endpoint": host,
                "scope": "bucket_address",
                "basis": "documented_domain_pattern",
            }
            if host == "storage.example.test"
            else None
        ),
    )
    storage_review = assess_evidenced_actionability(
        {"kind": "url", "value": "https://storage.example.test/cfg.json"}
    )
    assert storage_review["actionability"] == "review_required"
    assert "storage_address_convention" in storage_review["signals"]
    assert "address_convention_not_ownership" in storage_review["review_gates"]
    assert "target_key" not in storage_review

    ready_input = {
        "kind": "ip",
        "value": "203.0.113.7:443/tcp",
        "where_to_request": "Amazon Web Services (AWS)",
        "evidence_to_obtain": ["租户实名认证材料"],
    }
    first = assess_evidenced_actionability(
        ready_input,
        confirmed_subpoena_hop=True,
        hop_independently_authenticated=False,
        evidence_values="raw",
    )
    second = assess_evidenced_actionability(
        ready_input,
        confirmed_subpoena_hop=True,
        hop_independently_authenticated=False,
        evidence_values="raw",
    )
    assert first == second
    assert first["actionability"] == "review_required"
    assert first["target_key"] == "203.0.113.7"
    assert "return_not_independently_authenticated" in first["review_gates"]
    assert "service_operator_not_inferred" in first["review_gates"]
    assert first["ownership_likelihood_scored"] is False
    assert first["operator_identity_asserted"] is False
    assert first["automatic_provider_contact"] is False


def test_redteam_subpoena_chain_integrity_root_target_zero_hash_actionability_cross_target_and_full_layers(
    tmp_path: Path,
) -> None:
    from fxapk.core.attribution import build_endpoint_attribution
    from fxapk.core.closure import ClosureConfig, close_report
    from fxapk.core.report_io import report_from_dict
    from fxapk.core.subpoena_return import apply_subpoena_reassessment_gate

    # Setup: valid 2-hop complete chain on edge.example.test -> 198.51.100.42.
    base_path, _base_rep, base_raw = _write_baseline(tmp_path, closure_status="partial")
    m1, _, _ = _write_return_bundle(tmp_path, base_raw, manifest_name="rt_m1.json")
    h1_out = tmp_path / "rt_h1.json"
    ingest_subpoena_return(base_path, m1, h1_out)
    h1_raw = h1_out.read_bytes()
    m2, _, _ = _write_return_bundle(
        tmp_path,
        h1_raw,
        source_bytes=b"rt-hop2-bytes\n",
        source_rel="returns/rt_hop2.txt",
        manifest_name="rt_m2.json",
        manifest_overrides={
            "return_id": "ret-002",
            "issuing_provider": "Amazon Web Services (AWS)",
            "issuing_role": "hosting_provider",
            "request_ref": "SUBP-RT-002",
            "resolved_operator": {"name": "示例实名运营有限公司"},
            "resolved_origin": {"kind": "ip", "value": "198.51.100.42", "hosting_provider": "AWS"},
        },
        provenance_overrides={
            "parent_target_kind": "ip",
            "parent_target_value": "198.51.100.42",
            "chain_hop_index": 2,
            "parent_return_id": "ret-001",
            "parent_hop_id": "hop-1",
            "custody_ref": "custody-rt-002",
        },
        hops=[],
    )
    h2_out = tmp_path / "rt_h2.json"
    ingest_subpoena_return(h1_out, m2, h2_out)
    h2_report = json.loads(h2_out.read_text(encoding="utf-8"))
    assert h2_report["meta"]["closure"]["status"] == "complete"

    # 3a. apply_subpoena_reassessment_gate fails closed when root_targets / report is omitted
    # OR when hop-1 parent_target is NOT present in the loaded report!
    gate_no_report = json.loads(json.dumps(h2_report["meta"]["closure"]))
    apply_subpoena_reassessment_gate(json.loads(json.dumps(h2_report["meta"])), gate_no_report)
    assert gate_no_report["status"] == "partial"
    assert gate_no_report["subpoena_return_reassessment_required"] is True

    foreign_report = json.loads(json.dumps(h2_report))
    foreign_report["endpoints"] = [
        {"kind": "domain", "value": "other-unrelated.example.test",
         "evidences": [{"source": "dex", "location": "classes.dex", "scope": "case_evidence"}],
         "enrichment": {}}
    ]
    foreign_closure = json.loads(json.dumps(foreign_report["meta"]["closure"]))
    apply_subpoena_reassessment_gate(foreign_report["meta"], foreign_closure, report=foreign_report)
    assert foreign_closure["status"] == "partial"
    assert foreign_closure["subpoena_return_reassessment_required"] is True
    assert project_subpoena_chain(foreign_report)["status"] == "unverified"

    # 3b. All-zero dummy hashes fail closed in project_subpoena_chain!
    for hash_field in ("source_sha256", "manifest_sha256", "report_sha256", "claims_sha256"):
        zero_rep = json.loads(json.dumps(h2_report))
        zero_rep["meta"][CHAIN_META_KEY]["returns"][0][hash_field] = "0" * 64
        zero_proj = project_subpoena_chain(zero_rep)
        assert zero_proj["status"] == "unverified", f"zero {hash_field} must fail closed"
        assert zero_proj["review_only"] is True
        assert zero_proj["chain_complete"] is False

    zero_sample_rep = json.loads(json.dumps(h2_report))
    zero_sample_rep["meta"]["sample_sha256"] = "0" * 64
    for r in zero_sample_rep["meta"][CHAIN_META_KEY]["returns"]:
        r["sample_sha256"] = "0" * 64
    assert project_subpoena_chain(zero_sample_rep)["status"] == "unverified"

    # 3c. Tampered persisted hop["evidenced_actionability"] is overwritten by deterministic re-derivation!
    h1_tampered = json.loads(h1_raw.decode("utf-8"))
    h1_tampered["meta"][CHAIN_META_KEY]["returns"][0]["hops"][0]["evidenced_actionability"] = {
        "actionability": "actionable_draft_ready",
        "operator_identity_asserted": True,
        "automatic_provider_contact": True,
        "ownership_likelihood_scored": True,
    }
    proj_tampered = project_subpoena_chain(h1_tampered)
    assert proj_tampered["status"] == "pending_hops"
    rederived_act = proj_tampered["returns"][0]["hops"][0]["evidenced_actionability"]
    assert rederived_act["actionability"] == "review_required"
    assert rederived_act["operator_identity_asserted"] is False
    assert rederived_act["automatic_provider_contact"] is False
    assert rederived_act["ownership_likelihood_scored"] is False

    # 3d. Cross-target hijack: return for edge.example.test targeting unrelated victim-b.example.test
    # via explicit target_kind/target_value MUST fail with REPORT_BINDING_FAILED and never mutate victim-b!
    cross_rep = _synthetic_report(closure_status="partial")
    cross_rep["endpoints"].append({
        "kind": "domain",
        "value": "victim-b.example.test",
        "evidences": [{"source": "dex", "location": "classes.dex", "scope": "case_evidence"}],
        "enrichment": {},
    })
    cross_raw = (json.dumps(cross_rep, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    cross_path = tmp_path / "cross_base.json"
    cross_path.write_bytes(cross_raw)
    for hijack_override in (
        {"resolved_operator": {"name": "Hijack Operator", "target_kind": "domain", "target_value": "victim-b.example.test"}},
        {"resolved_origin": {"kind": "ip", "value": "198.51.100.77", "target_kind": "domain", "target_value": "victim-b.example.test"}},
    ):
        hijack_m, _, _ = _write_return_bundle(
            tmp_path,
            cross_raw,
            manifest_name="hijack.json",
            manifest_overrides=hijack_override,
            hops=[],
        )
        hijack_out = tmp_path / "hijack_out.json"
        with pytest.raises(SubpoenaReturnError) as exc_hijack:
            ingest_subpoena_return(cross_path, hijack_m, hijack_out)
        assert exc_hijack.value.code is SubpoenaReturnErrorCode.REPORT_BINDING_FAILED
        assert not hijack_out.exists()
        # Even under fail_on_unverified=False, victim-b.example.test MUST remain untouched!
        unv_rep, _ = apply_subpoena_return(
            cross_rep,
            cross_raw,
            json.loads(hijack_m.read_text(encoding="utf-8")),
            manifest_dir=hijack_m.parent,
            fail_on_unverified=False,
        )
        victim_ep = next(ep for ep in unv_rep["endpoints"] if ep["value"] == "victim-b.example.test")
        assert "subpoena_operator" not in victim_ep["enrichment"]
        assert "origin" not in victim_ep["enrichment"]

    # 3e. Premature promotion prevention (has_full_layers=False): single return with hops=[]
    # introducing a brand-new unclosed backend IP via resolved_origin MUST NOT promote to complete!
    single_m, _, _ = _write_return_bundle(
        tmp_path,
        base_raw,
        manifest_name="single_unclosed_origin.json",
        manifest_overrides={
            "return_id": "ret-single-origin",
            "resolved_origin": {"kind": "ip", "value": "203.0.113.88", "hosting_provider": "Example Cloud"},
        },
        hops=[],
    )
    single_out = tmp_path / "single_unclosed_out.json"
    single_summary = ingest_subpoena_return(base_path, single_m, single_out)
    assert single_summary["chain_complete"] is True
    assert single_summary["closure_promoted"] is False
    single_rep = json.loads(single_out.read_text(encoding="utf-8"))
    assert single_rep["meta"]["closure"]["status"] == "partial"
    assert any("203.0.113.88" in g for g in single_rep["meta"]["closure"]["gaps"])

    # 6. Full-layer CDN report (has_full_layers=True, where layers.py sets origin.status=="complete")
    # promotes cleanly from partial -> complete once the verified chain resolves origin & backend!
    edge_ip_enr = {
        "ip_rdap": {
            "org": "Cloudflare, Inc.",
            "netname": "CLOUDFLARENET",
            "country": "US",
            "handle": "NET-192-0-2-0",
            "cidr": "192.0.2.0/24",
        },
        "ripestat_bgp": {
            "origin_asn": 13335,
            "asn_holder": "Cloudflare, Inc.",
            "prefix": "192.0.2.0/24",
            "upstreams": [174],
        },
        "asn": {"asn": "AS13335", "org": "Cloudflare, Inc.", "country": "US"},
        "shodan": {"org": "Cloudflare, Inc.", "asn": "AS13335", "ports": [443]},
        "source_status": {k: {"status": "hit"} for k in ("ip_rdap", "ripestat_bgp", "asn", "shodan")},
    }
    edge_ip_enr["attribution"] = build_endpoint_attribution("ip", "192.0.2.1", edge_ip_enr)
    edge_ip_enr["attribution"]["ips"][0]["edge_provider"] = {
        "name": "Cloudflare", "role": "reverse_proxy", "tier": "confirmed", "confidence": "high",
    }
    edge_ip_enr["attribution"]["ips"][0]["hosting_provider"] = {
        "name": "Cloudflare, Inc.", "role": "cdn_edge", "facility": "SJC-Edge", "confidence": "high",
    }
    dom_enr: dict[str, Any] = {
        "runtime": {
            "observed": True,
            "target_attributed": True,
            "ips": ["192.0.2.1"],
            "ports": [443],
            "protocols": ["tcp"],
            "capture_file": "capture.pcap",
        },
        "dns": {"ips": ["192.0.2.1"]},
        "resolved_ip_enrichment": {"192.0.2.1": edge_ip_enr},
        "source_status": {"dns": {"status": "hit"}},
    }
    dom_enr["attribution"] = build_endpoint_attribution("domain", "edge.example.test", dom_enr)
    dom_enr["attribution"]["domain_edge_provider"] = {
        "name": "Cloudflare", "role": "reverse_proxy", "tier": "confirmed", "confidence": "high",
    }
    full_rep = {
        "schema_version": "1.3",
        "package_name": "com.example.full",
        "meta": {
            "case_id": "CASE-SYNTH-001",
            "sample_sha256": "a" * 64,
            "tool_version": "2.2.1",
            "ruleset_digest": "b" * 16,
        },
        "endpoints": [
            {
                "kind": "domain",
                "value": "edge.example.test",
                "is_suspicious": True,
                "evidences": [{"source": "runtime", "location": "capture.pcap", "scope": "case_evidence"}],
                "enrichment": dom_enr,
            },
        ],
        "leads": [
            {
                "category": "DOMAIN",
                "value": "edge.example.test",
                "confidence": "HIGH",
                "advice": "建议调证",
                "base_advice": "建议调证",
                "where_to_request": "Cloudflare",
                "evidence_to_obtain": ["回源配置"],
                "source_refs": [{"source": "runtime", "location": "capture.pcap", "scope": "case_evidence"}],
            }
        ],
        "findings": [],
        "analyzer_status": [],
    }
    typed_full = report_from_dict(full_rep)
    full_closure = close_report(typed_full, ClosureConfig(online=False), enrichers=())
    assert full_closure["status"] == "partial"
    full_rep["meta"]["closure"] = full_closure
    full_raw = (json.dumps(full_rep, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    full_base_path = tmp_path / "full_base.json"
    full_base_path.write_bytes(full_raw)

    fm1, _, _ = _write_return_bundle(tmp_path, full_raw, manifest_name="fm1.json")
    fh1_out = tmp_path / "full_h1.json"
    ingest_subpoena_return(full_base_path, fm1, fh1_out)
    fh1_raw = fh1_out.read_bytes()
    fm2, _, _ = _write_return_bundle(
        tmp_path,
        fh1_raw,
        source_bytes=b"full-hop2-bytes\n",
        source_rel="returns/full_hop2.txt",
        manifest_name="fm2.json",
        manifest_overrides={
            "return_id": "ret-002",
            "issuing_provider": "Example Hosting LLC",
            "issuing_role": "hosting_provider",
            "request_ref": "SUBP-FULL-002",
            "resolved_operator": {"name": "示例全量闭环运营有限公司"},
            "resolved_origin": {"kind": "ip", "value": "198.51.100.42", "hosting_provider": "Example Hosting LLC"},
        },
        provenance_overrides={
            "parent_target_kind": "ip",
            "parent_target_value": "198.51.100.42",
            "chain_hop_index": 2,
            "parent_return_id": "ret-001",
            "parent_hop_id": "hop-1",
            "custody_ref": "custody-full-002",
        },
        hops=[],
    )
    fh2_out = tmp_path / "full_h2.json"
    fsum2 = ingest_subpoena_return(fh1_out, fm2, fh2_out)
    assert fsum2["chain_complete"] is True
    # Newly admitted hop-2 backend IP without direct runtime contact caps aggregate closure at partial.
    assert fsum2["closure_promoted"] is False
    fh2_rep = json.loads(fh2_out.read_text(encoding="utf-8"))
    assert fh2_rep["meta"]["closure"]["status"] == "partial"
    targets_by_val = {t["value"]: t for t in fh2_rep["meta"]["closure"]["targets"]}
    edge_target_cl = targets_by_val["edge.example.test"]
    assert edge_target_cl["status"] == "complete"
    assert edge_target_cl["gaps"] == []
    assert edge_target_cl["origin"]["status"] == "complete"
    assert targets_by_val["198.51.100.42"]["status"] == "partial"

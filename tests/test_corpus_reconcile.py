"""P1 explicit Phase-1 inventory to corpus reconciliation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from typer.testing import CliRunner

from fxapk import cli
from fxapk.core import corpus
from fxapk.core import corpus_catalog as catalog
from fxapk.core.case_package import create_case_package


runner = CliRunner()


def _write_report(path: Path, *, sha: str = "a" * 64) -> None:
    payload = {
        "schema_version": "1.1",
        "package_name": "com.example.synthetic",
        "analysis_status": "complete",
        "completeness": 1.0,
        "leads": [],
        "endpoints": [],
        "findings": [],
        "meta": {
            "sample_sha256": sha,
            "tool_version": "1.5.4",
            "ruleset_digest": "b" * 16,
        },
    }
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")


def _write_inventory(path: Path, report_path: str, *, case_id: str = "case-a") -> None:
    path.write_text(
        json.dumps({"case_id": case_id, "report_path": report_path}, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _rewrite_package_id(payload: dict) -> None:
    body = {key: value for key, value in payload.items() if key != "package_id"}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload["package_id"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_reconcile_defaults_to_read_only_then_apply_ingests(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    inventory = tmp_path / "inventory.jsonl"
    corpus_root = tmp_path / "external-corpus"
    _write_report(report)
    _write_inventory(inventory, "report.json")

    dry = corpus.reconcile_inventory(corpus_root, inventory, apply=False)
    assert dry["counts"]["missing_record"] == 1
    assert dry["applied"] is False
    assert not (corpus_root / "manifest.jsonl").exists()

    applied = corpus.reconcile_inventory(corpus_root, inventory, apply=True)
    assert applied["counts"]["in_sync"] == 1
    assert applied["added"] == 1
    [entry] = corpus.load_manifest(corpus_root)
    assert entry["case_ids"] == ["case-a"]


def test_reconcile_never_infers_case_id_from_parent_directory(tmp_path: Path) -> None:
    report = tmp_path / "case-from-directory" / "report.json"
    report.parent.mkdir()
    inventory = tmp_path / "inventory.jsonl"
    _write_report(report)
    inventory.write_text(
        json.dumps({"report_path": str(report)}, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    result = corpus.reconcile_inventory(tmp_path / "corpus", inventory, apply=True)

    assert result["counts"]["invalid_report"] == 1
    assert result["applied"] is False
    assert not (tmp_path / "corpus" / "manifest.jsonl").exists()


def test_reconcile_rejects_non_string_case_id(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    inventory = tmp_path / "inventory.jsonl"
    _write_report(report)
    inventory.write_text(
        json.dumps({"case_id": 123, "report_path": str(report)}) + "\n",
        encoding="utf-8",
    )

    result = corpus.reconcile_inventory(tmp_path / "corpus", inventory, apply=True)

    assert result["counts"]["invalid_report"] == 1
    assert result["applied"] is False
    assert "字符串" in str(result["items"][0]["reason"])
    assert not corpus.manifest_path(tmp_path / "corpus").exists()


def test_reconcile_rejects_nonstandard_json_constants(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    inventory = tmp_path / "inventory.jsonl"
    corpus_root = tmp_path / "external-corpus"
    _write_report(report)
    payload = json.loads(report.read_text(encoding="utf-8"))
    payload["meta"]["nonstandard"] = float("nan")
    report.write_text(json.dumps(payload, allow_nan=True), encoding="utf-8")
    _write_inventory(inventory, str(report))

    result = corpus.reconcile_inventory(corpus_root, inventory, apply=True)

    assert result["counts"]["invalid_report"] == 1
    assert result["applied"] is False
    assert "non-finite JSON number" in str(result["items"][0]["reason"])
    assert not corpus.manifest_path(corpus_root).exists()


def test_reconcile_cli_is_dry_run_unless_apply_is_explicit(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    inventory = tmp_path / "inventory.jsonl"
    corpus_root = tmp_path / "external-corpus"
    _write_report(report)
    _write_inventory(inventory, str(report))

    result = runner.invoke(
        cli.app,
        ["corpus", "reconcile", str(inventory), "--corpus", str(corpus_root)],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["applied"] is False
    assert payload["counts"]["missing_record"] == 1
    assert not (corpus_root / "manifest.jsonl").exists()


def test_reconcile_detects_tampered_corpus_bytes_even_when_manifest_hash_matches(
    tmp_path: Path,
) -> None:
    report = tmp_path / "report.json"
    inventory = tmp_path / "inventory.jsonl"
    corpus_root = tmp_path / "external-corpus"
    _write_report(report)
    _write_inventory(inventory, str(report))
    corpus.reconcile_inventory(corpus_root, inventory, apply=True)
    [entry] = corpus.load_manifest(corpus_root)
    (corpus_root / str(entry["report_path"])).write_text("{}", encoding="utf-8")

    result = corpus.reconcile_inventory(corpus_root, inventory, apply=False)

    assert result["counts"]["content_conflict"] == 1
    assert "case_conflict" not in result["counts"]


def test_reconcile_apply_reports_path_collision_as_content_conflict(
    tmp_path: Path,
) -> None:
    corpus_root = tmp_path / "external-corpus"
    original = tmp_path / "original.json"
    incoming = tmp_path / "incoming.json"
    inventory = tmp_path / "inventory.jsonl"
    _write_report(original, sha="same?path")
    _write_report(incoming, sha="same*path")
    original_payload = json.loads(original.read_text(encoding="utf-8"))
    corpus.add_report(
        corpus_root,
        original_payload,
        original.read_text(encoding="utf-8"),
        case_id="case-a",
    )
    _write_inventory(inventory, str(incoming), case_id="case-b")

    result = corpus.reconcile_inventory(corpus_root, inventory, apply=True)

    assert result["counts"]["content_conflict"] == 1
    assert result["counts"]["missing_record"] == 0
    assert result["added"] == 0
    assert result["case_bound"] == 0


def test_reconcile_apply_reloads_final_quarantine_state(
    tmp_path: Path,
    monkeypatch,
) -> None:  # type: ignore[no-untyped-def]
    report = tmp_path / "report.json"
    inventory = tmp_path / "inventory.jsonl"
    corpus_root = tmp_path / "external-corpus"
    _write_report(report)
    payload = json.loads(report.read_text(encoding="utf-8"))
    seeded = corpus.add_report(
        corpus_root,
        payload,
        report.read_text(encoding="utf-8"),
    )
    key = tuple(seeded["key"])
    _write_inventory(inventory, str(report), case_id="case-a")
    original_add = corpus.add_report

    def quarantine_then_bind(*args, **kwargs):  # type: ignore[no-untyped-def]
        catalog.set_record_state(
            corpus_root,
            key,
            state=catalog.RECORD_QUARANTINED,
            reason="concurrent review quarantine",
        )
        return original_add(*args, **kwargs)

    monkeypatch.setattr(corpus, "add_report", quarantine_then_bind)

    result = corpus.reconcile_inventory(corpus_root, inventory, apply=True)

    assert result["counts"]["quarantined"] == 1
    assert result["counts"]["in_sync"] == 0
    assert result["case_bound"] == 1


def test_reconcile_accepts_verified_case_package_directly(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    package = tmp_path / "case-package.json"
    corpus_root = tmp_path / "external-corpus"
    _write_report(report)
    create_case_package(
        report,
        package,
        case_id="case-from-package",
        producer="phase1",
    )

    dry = corpus.reconcile_inventory(corpus_root, package, apply=False)
    applied = corpus.reconcile_inventory(corpus_root, package, apply=True)

    assert dry["input_kind"] == "case_package"
    assert dry["counts"]["missing_record"] == 1
    assert isinstance(dry["items"][0]["package_id"], str)
    assert applied["counts"]["in_sync"] == 1
    [entry] = corpus.load_manifest(corpus_root)
    assert entry["case_ids"] == ["case-from-package"]


def test_reconcile_rejects_case_package_with_tampered_report(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    package = tmp_path / "case-package.json"
    corpus_root = tmp_path / "external-corpus"
    _write_report(report)
    create_case_package(report, package, case_id="case-a", producer="phase1")
    report.write_text(report.read_text(encoding="utf-8") + "\n", encoding="utf-8")

    result = corpus.reconcile_inventory(corpus_root, package, apply=True)

    assert result["input_kind"] == "case_package"
    assert result["counts"]["invalid_report"] == 1
    assert not corpus.manifest_path(corpus_root).exists()


def test_reconcile_cli_tampered_case_package_exits_nonzero_with_json_result(
    tmp_path: Path,
) -> None:
    report = tmp_path / "report.json"
    package = tmp_path / "case-package.json"
    corpus_root = tmp_path / "external-corpus"
    _write_report(report)
    create_case_package(report, package, case_id="case-a", producer="phase1")
    report.write_text(report.read_text(encoding="utf-8") + "\n", encoding="utf-8")

    result = runner.invoke(
        cli.app,
        ["corpus", "reconcile", str(package), "--apply", "--corpus", str(corpus_root)],
    )

    assert result.exit_code == 1
    assert json.loads(result.stdout)["counts"]["invalid_report"] == 1
    assert "未被安全接收" in result.stderr


def test_reconcile_rejects_stale_case_package_snapshot(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    package = tmp_path / "case-package.json"
    _write_report(report)
    create_case_package(report, package, case_id="case-a", producer="phase1")
    report_payload = json.loads(report.read_text(encoding="utf-8"))
    report_payload["analysis_status"] = "failed"
    report.write_text(json.dumps(report_payload, ensure_ascii=False), encoding="utf-8")
    package_payload = json.loads(package.read_text(encoding="utf-8"))
    artifact = next(item for item in package_payload["artifacts"] if item["kind"] == "report")
    raw = report.read_bytes()
    artifact["sha256"] = hashlib.sha256(raw).hexdigest()
    artifact["size"] = len(raw)
    _rewrite_package_id(package_payload)
    package.write_text(json.dumps(package_payload, ensure_ascii=False), encoding="utf-8")

    result = corpus.reconcile_inventory(tmp_path / "corpus", package, apply=True)

    assert result["counts"]["invalid_report"] == 1
    assert "analysis_snapshot" in str(result["items"][0]["reason"])


def test_reconcile_rejects_case_package_report_path_escape(tmp_path: Path) -> None:
    package_root = tmp_path / "package"
    package_root.mkdir()
    report = package_root / "report.json"
    outside = tmp_path / "outside.json"
    package = package_root / "case-package.json"
    _write_report(report)
    outside.write_bytes(report.read_bytes())
    create_case_package(report, package, case_id="case-a", producer="phase1")
    payload = json.loads(package.read_text(encoding="utf-8"))
    artifact = next(item for item in payload["artifacts"] if item["kind"] == "report")
    artifact["path"] = "../outside.json"
    artifact["sha256"] = hashlib.sha256(outside.read_bytes()).hexdigest()
    artifact["size"] = outside.stat().st_size
    _rewrite_package_id(payload)
    package.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    result = corpus.reconcile_inventory(tmp_path / "corpus", package, apply=True)

    assert result["counts"]["invalid_report"] == 1
    assert "escapes package root" in str(result["items"][0]["reason"])


def test_b1_7_reconcile_bounds_size_and_refuses_unverified_rea_intake(
    tmp_path: Path, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """B1-7: reconcile_inventory enforces regular-file size ceilings and refuses unverified REA intake."""
    from fxapk.core.rea_intake import write_rea_bundle_marker

    rea_diag = "unverified REA observation cannot be admitted as direct case evidence"

    # 1. Oversize inventory file is rejected before ingestion.
    report = tmp_path / "report.json"
    inventory = tmp_path / "inventory.jsonl"
    _write_report(report)
    _write_inventory(inventory, str(report))
    with monkeypatch.context() as mp:
        mp.setattr(corpus, "RECONCILE_MAX_INVENTORY_BYTES", 16)
        res_inv = corpus.reconcile_inventory(tmp_path / "corpus-inv", inventory, apply=True)
    assert res_inv["counts"]["invalid_report"] == 1
    assert res_inv["items"][0]["line"] == 0
    assert not corpus.manifest_path(tmp_path / "corpus-inv").exists()

    # 2. Oversize report file is rejected before ingestion.
    with monkeypatch.context() as mp:
        mp.setattr(corpus, "RECONCILE_MAX_REPORT_BYTES", 32)
        res_rep = corpus.reconcile_inventory(tmp_path / "corpus-rep", inventory, apply=True)
    assert res_rep["counts"]["invalid_report"] == 1
    assert not corpus.manifest_path(tmp_path / "corpus-rep").exists()

    # 3. Inventory stored inside an unverified REA bundle is refused.
    rea_inv_dir = tmp_path / "rea-inv-bundle"
    rea_inv_dir.mkdir()
    write_rea_bundle_marker(rea_inv_dir)
    rea_inv = rea_inv_dir / "inventory.jsonl"
    _write_inventory(rea_inv, str(report))
    res_rea_inv = corpus.reconcile_inventory(tmp_path / "corpus-rea-inv", rea_inv, apply=True)
    assert res_rea_inv["counts"]["invalid_report"] == 1
    assert res_rea_inv["items"][0]["reason"] == rea_diag
    assert not corpus.manifest_path(tmp_path / "corpus-rea-inv").exists()

    # 4. Report inside an unverified REA bundle (referenced from clean inventory) is refused.
    rea_rep_dir = tmp_path / "rea-rep-bundle"
    rea_rep_dir.mkdir()
    write_rea_bundle_marker(rea_rep_dir)
    rea_rep = rea_rep_dir / "report.json"
    _write_report(rea_rep)
    clean_inv = tmp_path / "clean-inventory.jsonl"
    _write_inventory(clean_inv, str(rea_rep))
    res_rea_rep = corpus.reconcile_inventory(tmp_path / "corpus-rea-rep", clean_inv, apply=True)
    assert res_rea_rep["counts"]["invalid_report"] == 1
    assert res_rea_rep["items"][0]["reason"] == rea_diag
    assert not corpus.manifest_path(tmp_path / "corpus-rea-rep").exists()

    # 5. Renamed REA envelope document referenced as report.json is refused.
    rea_doc = tmp_path / "renamed-rea.json"
    rea_doc.write_text(
        json.dumps({
            "ok": True,
            "data": {
                "operation": "inspect_web_page",
                "predicate_type": "rea.web-page-inspection",
                "provider": {"id": "rea-cdp-browser", "version": "2"},
            },
        }),
        encoding="utf-8",
    )
    inv_doc = tmp_path / "inv-rea-doc.jsonl"
    _write_inventory(inv_doc, str(rea_doc))
    res_rea_doc = corpus.reconcile_inventory(tmp_path / "corpus-rea-doc", inv_doc, apply=True)
    assert res_rea_doc["counts"]["invalid_report"] == 1
    assert res_rea_doc["items"][0]["reason"] == rea_diag
    assert not corpus.manifest_path(tmp_path / "corpus-rea-doc").exists()

    # 6. Case package inside an unverified REA bundle is refused.
    rea_pkg_dir = tmp_path / "rea-pkg-bundle"
    rea_pkg_dir.mkdir()
    pkg_rep = rea_pkg_dir / "report.json"
    pkg_manifest = rea_pkg_dir / "case-package.json"
    _write_report(pkg_rep)
    create_case_package(pkg_rep, pkg_manifest, case_id="case-a", producer="phase1")
    write_rea_bundle_marker(rea_pkg_dir)
    res_rea_pkg = corpus.reconcile_inventory(tmp_path / "corpus-rea-pkg", pkg_manifest, apply=True)
    assert res_rea_pkg["counts"]["invalid_report"] == 1
    assert res_rea_pkg["items"][0]["reason"] == rea_diag
    assert not corpus.manifest_path(tmp_path / "corpus-rea-pkg").exists()

    # 7. Case package with an oversize report is rejected BEFORE verify_case_package hashes artifacts.
    from fxapk.core import case_package as cp_mod
    from fxapk.core import rea_intake as rea_mod

    over_dir = tmp_path / "over-pkg"
    over_dir.mkdir()
    over_rep = over_dir / "report.json"
    over_pkg = over_dir / "case-package.json"
    _write_report(over_rep)
    create_case_package(over_rep, over_pkg, case_id="case-a", producer="phase1")
    hashed_paths: list[Path] = []
    real_sha256 = cp_mod._sha256

    def spy_sha256(path: Path) -> str:
        hashed_paths.append(path)
        return real_sha256(path)

    with monkeypatch.context() as mp:
        mp.setattr(corpus, "RECONCILE_MAX_REPORT_BYTES", 32)
        mp.setattr(cp_mod, "_sha256", spy_sha256)
        res_over_pkg = corpus.reconcile_inventory(tmp_path / "corpus-over-pkg", over_pkg, apply=True)
    assert res_over_pkg["input_kind"] == "case_package"
    assert res_over_pkg["counts"]["invalid_report"] == 1
    assert hashed_paths == []
    assert not corpus.manifest_path(tmp_path / "corpus-over-pkg").exists()

    # 8. reconcile_inventory shares a single ReaIntakeBudget with verify_case_package.
    pkg_size = over_pkg.stat().st_size
    rep_size = over_rep.stat().st_size
    shared_limit = max(pkg_size, rep_size) + 16
    assert shared_limit < pkg_size + rep_size
    with monkeypatch.context() as mp:
        mp.setattr(rea_mod, "INTAKE_READ_BUDGET_BYTES", shared_limit)
        res_budget = corpus.reconcile_inventory(tmp_path / "corpus-budget", over_pkg, apply=True)
    assert res_budget["input_kind"] == "case_package"
    assert res_budget["counts"]["invalid_report"] == 1
    assert "unverified REA recognition exceeded the intake read budget" in str(
        res_budget["items"][0]["reason"]
    )
    assert not corpus.manifest_path(tmp_path / "corpus-budget").exists()

    # 9. Mixed inventory (valid row + REA-refused row) does not write manifest.jsonl.
    mixed_inv = tmp_path / "mixed-inventory.jsonl"
    mixed_inv.write_text(
        json.dumps({"case_id": "case-a", "report_path": str(report)}, ensure_ascii=False)
        + "\n"
        + json.dumps({"case_id": "case-b", "report_path": str(rea_doc)}, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )
    res_mixed = corpus.reconcile_inventory(tmp_path / "corpus-mixed", mixed_inv, apply=True)
    assert res_mixed["added"] == 0
    assert res_mixed["applied"] is False
    assert res_mixed["counts"]["invalid_report"] == 1
    assert res_mixed["counts"]["missing_record"] == 1
    assert not corpus.manifest_path(tmp_path / "corpus-mixed").exists()

    # 10. Symlink loop RuntimeError from Path.resolve() is converted to invalid_report.
    real_resolve = Path.resolve

    def boom_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "report.json" and self.parent == over_dir.resolve():
            raise RuntimeError("Symlink loop")
        return real_resolve(self, strict=strict)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "resolve", boom_resolve)
        res_loop = corpus.reconcile_inventory(tmp_path / "corpus-loop", over_pkg, apply=True)
    assert res_loop["counts"]["invalid_report"] == 1
    assert res_loop["items"][0]["reason"] == "RuntimeError"
    assert not corpus.manifest_path(tmp_path / "corpus-loop").exists()

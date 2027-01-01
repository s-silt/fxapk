from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, NoReturn

import typer

from fxapk.core.atomic import atomic_create_bytes
from fxapk.core.clue_metrics import clue_ref, evaluate_clues_v2
from fxapk.core.integrity import sha256_canonical_json
from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, SMALL_JSON_MAX_BYTES, load_json_file, loads_bounded, read_bytes_bounded
from fxapk.core.recognition_labels import RecognitionLabelSet
from fxapk.core.recognition_training import SplitManifest, SplitManifestError


def _fail(code: str) -> NoReturn:
    typer.echo(f"error: {code}", err=True)
    raise typer.Exit(2)


def _unique(pairs: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_key")
        result[key] = value
    return result


def _read(path: Path) -> dict:
    result = load_json_file(path, limit=SMALL_JSON_MAX_BYTES, object_pairs_hook=_unique)
    if not isinstance(result, dict):
        raise ValueError("document_invalid")
    sha256_canonical_json(result)
    return result


def _publish(out: Path, payload: dict) -> None:
    encoded = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    if not atomic_create_bytes(out, encoded):
        _fail("out_exists")
    typer.echo("sha256=" + hashlib.sha256(encoded).hexdigest())


def _local(directory: Path, value: object) -> Path:
    if not isinstance(value, str) or not value.strip() or Path(value).anchor or ".." in Path(value).parts:
        raise ValueError("invalid_local_path")
    path = (directory / value).resolve()
    if not path.is_relative_to(directory.resolve()) or not path.is_file():
        raise ValueError("local_file_missing")
    return path


def _verified_labels(labels: RecognitionLabelSet, evidence: Path | None) -> frozenset[str]:
    if evidence is None:
        return frozenset()
    refs = _read(evidence)
    verified = set()
    for record in labels.effective:
        if record.kind != "clue_judgment" or not record.evidence_ref:
            continue
        ref = refs.get(record.evidence_ref)
        if not isinstance(ref, dict) or not record.sample_sha256 or (
            ref.get("sample_sha256"), ref.get("clue_ref")
        ) != (record.sample_sha256, record.clue_ref):
            continue
        try:
            source = _local(evidence.parent, ref.get("path"))
            raw = read_bytes_bounded(source, REPORT_JSON_MAX_BYTES)
        except (OSError, ValueError, OverflowError):
            raw = b""
        if raw and hashlib.sha256(raw).hexdigest() == ref.get("sha256"):
            verified.add(record.record_id)
    return frozenset(verified)


def evaluate_v2(
    predictions: Path, report: Path | None, evidence: Path | None, labels: RecognitionLabelSet,
    labels_digest: str, manifest: SplitManifest, split: str, params: dict,
) -> dict:
    from fxapk.report.clue_predictions import replay_predictions

    try:
        payload = _read(predictions)
        rows, resolved, sample, state = replay_predictions(payload, report)
        verified = _verified_labels(labels, evidence)
        result = evaluate_clues_v2(
            labels, manifest, split, rows if state != "failed" else (), top_n=params["top_n"], layers=params["layers"],
            resolved=resolved, verified_labels=verified, sample=sample,
        )
        provenance = result["provenance"]
        provenance["execution"] = state
        result["metrics"]["execution_failed"] = int(state == "failed")
        result["metrics"]["unresolved_count"] = sum(row["evidence"] != "resolved" for row in result["rows"])
        provenance["predictions_digest"] = sha256_canonical_json(payload)
        provenance["manifest_labels_match"] = manifest.labels_digest == labels_digest
        provenance["verified_labels"] = len(verified)
        if not provenance["manifest_labels_match"]:
            provenance["promotion_eligible"] = False
        return result
    except (OSError, ValueError, OverflowError, TypeError, KeyError, AttributeError):
        _fail("clue_evaluation_input_invalid")


def clue_export(
    report: Path = typer.Option(..., "--report", help="冻结的 report.json。"),
    out: Path = typer.Option(..., "--out", help="新建的无标签预测及来源索引。"),
) -> None:
    """按摘要的生产顺序导出线索及回查位置。"""
    from fxapk.report.clue_predictions import export_predictions

    try:
        _publish(out, export_predictions(report))
    except (OSError, ValueError, OverflowError, TypeError, KeyError, AttributeError):
        _fail("clue_export_input_invalid")


def _pinned(path: Path, digest: str) -> dict:
    raw = read_bytes_bounded(path, REPORT_JSON_MAX_BYTES)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("receipt_mismatch")
    result = loads_bounded(raw, object_pairs_hook=_unique)
    if not isinstance(result, dict):
        raise ValueError("invalid_receipt")
    return result


def _reviews(path: Path | None, digest: str | None, versions: dict) -> dict:
    if path is None and digest is None:
        return {}
    if not path or not digest:
        raise ValueError("review_digest_required")
    data = _pinned(path, digest)
    result: dict = {}
    for item in [*data["samples"].values(), *data["report_pairs"]]:
        binding = item["binding"]
        if binding["rule"] != "release-lead-review-v1":
            raise ValueError("review_rule")
        if binding["revisions"][:2] != [versions[k]["revision"] for k in ("base", "candidate")]:
            raise ValueError("review_revision_mismatch")
        sample = binding["sample_sha256"]
        before, after = binding["reports"]
        for i, change in enumerate(item.get("lead_review", [])):
            raw = {k: v for k, v in change.items() if k not in ("id", "status", "review_id", "reason_record")}
            if change["id"] != sha256_canonical_json([binding, i, raw]) or change["status"] not in (
                "accept", "reject", "pending",
            ):
                raise ValueError("review_id_invalid")
            row = change if "category" in change else change.get("new")
            if not isinstance(row, dict) or "category" not in row:
                raise ValueError("review_not_locatable")
            ref = change.get("new_effective", {}).get("instance_ref")
            if ref is None:
                ref = clue_ref(sample, row["category"], row["value"])
            elif not isinstance(ref, str) or not re.fullmatch("[0-9a-f]{64}", ref):
                raise ValueError("review_not_locatable")
            key = sha256_canonical_json([sample, ref])
            refs = result.setdefault((sample, before, after), {}).setdefault(key, [])
            refs.append({"id": change["id"], "status": change["status"]})
    return result


def _evidence_digest(path: Path | None) -> str | None:
    return sha256_canonical_json(_read(path)) if path else None


def clue_seal(
    manifest: Path = typer.Option(..., "--manifest"),
    labels: Path = typer.Option(..., "--labels"),
    corpus: Path = typer.Option(..., "--corpus"),
    time_table: Path = typer.Option(..., "--time-table"),
    config: Path = typer.Option(..., "--config"),
    protocol: Path = typer.Option(..., "--protocol"),
    out: Path = typer.Option(..., "--out"),
    evidence: Path | None = typer.Option(None, "--evidence"),
) -> None:
    """按原始关系重建切分，封存标签、样本、版本和评分协议。"""
    from fxapk.commands import evaluate_cli, split_cli
    from fxapk.core.clue_benchmark import freeze
    from fxapk.core.recognition_training import SplitConfig, build_split_manifest

    try:
        original, digest = evaluate_cli._load_manifest(manifest)
        truth, labels_digest = evaluate_cli._load_labels(labels)
        catalog, revision = split_cli._catalog_inputs(corpus)
        cfg = SplitConfig(**split_cli._load_config(config), labels_digest=labels_digest, catalog_revision=revision)
        rebuilt = build_split_manifest(catalog, truth, split_cli._load_time_table(time_table), cfg)
        if original != rebuilt:
            _fail("split_rebuild_mismatch")
        payload = freeze(
            original, digest, truth, _verified_labels(truth, evidence), _read(protocol), len(catalog),
            _evidence_digest(evidence),
        )
        _publish(out, payload)
    except (OSError, ValueError, OverflowError, TypeError, KeyError, SplitManifestError):
        _fail("clue_seal_input_invalid")


def clue_pair(
    manifest: Path = typer.Option(..., "--manifest"),
    labels: Path = typer.Option(..., "--labels"),
    seal: Path = typer.Option(..., "--seal"),
    seal_sha256: str = typer.Option(..., "--seal-sha256"),
    runs: Path = typer.Option(..., "--runs"),
    out: Path = typer.Option(..., "--out"),
    evidence: Path | None = typer.Option(None, "--evidence"),
    review: Path | None = typer.Option(None, "--review"),
    review_sha256: str | None = typer.Option(None, "--review-sha256"),
) -> None:
    """核验封存件，配对比较两个版本在两个证据面上的结果。"""
    from fxapk.commands import evaluate_cli
    from fxapk.core.clue_benchmark import compare_runs, freeze
    from fxapk.report.clue_predictions import export_predictions

    try:
        frozen = _pinned(seal, seal_sha256)
        original, digest = evaluate_cli._load_manifest(manifest)
        truth, labels_digest = evaluate_cli._load_labels(labels)
        current = freeze(
            original, digest, truth, _verified_labels(truth, evidence), frozen["protocol"],
            frozen["counts"]["catalog_rows"], _evidence_digest(evidence),
        )
        if original.labels_digest != labels_digest or sha256_canonical_json(frozen) != sha256_canonical_json(current):
            _fail("seal_mismatch")
        schedule = _read(runs)
        result = compare_runs(
            frozen, truth, original, schedule, lambda name: export_predictions(_local(runs.parent, name)),
            _reviews(review, review_sha256, frozen["protocol"]["versions"]),
        )
        result.update(seal_sha256=seal_sha256, runs_digest=sha256_canonical_json(schedule), review_sha256=review_sha256)
        _publish(out, result)
    except (OSError, ValueError, OverflowError, TypeError, KeyError, AttributeError, SplitManifestError):
        _fail("clue_pair_input_invalid")

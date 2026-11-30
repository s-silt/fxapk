"""Join verified packages and review coverage into pre-report materials only.

No network, report rendering, report mutation or automatic evidence acceptance.
The optional run history follows the sanitized handoff's declaration contract;
its provenance is explicitly unverified until original run artifacts are checked.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
import os
from pathlib import Path
from typing import Any

from fxapk.core.corpus_sqlite import _is_reparse_or_symlink

from fxapk.core.closure.layers import assemble_target_closure
from fxapk.core.closure.gates import _capture_meta, evaluate_capture_quality
from fxapk.core.models import Report
from fxapk.core.closure.targets import _select_targets_with_stats
from fxapk.core.integrity import sha256_hex
from fxapk.core.corpus import manifest_entry
from fxapk.core.linkage_review import build_review_groups
from fxapk.core.provider_review import project_provider_review, build_source_worklist
from fxapk.core.report_io import report_from_dict
from fxapk.core.phase2.run_review import (
    PreparationError as PreparationError,
    build_run_review as build_run_review,
)
from fxapk.core.phase2.evidence_map import PackageEvidenceIndex
from fxapk.core.phase2.inventory import (
    InventoryLimits, _read_json_bounded, _registered_report_path, audit_coverage,
    build_inventory,
)
from fxapk.core.phase2.link import GATE_RECEIPT_SCHEMA_VERSION
from fxapk.core.phase2.survey import (
    _OBSERVATION_STATES, SurveyAssessment, SurveyError, load_survey,
)

SCHEMA_VERSION = "pre-report-materials/1.0"
def _stage_observations(payload: Mapping[str, Any], report: Report) -> dict[str, Any]:
    meta = payload.get("meta")
    meta = meta if isinstance(meta, Mapping) else {}
    analyzer_status = payload.get("analyzer_status")
    analyzer_status = analyzer_status if isinstance(analyzer_status, list) else []
    names = {row.get("name") for row in analyzer_status if isinstance(row, Mapping)
             and isinstance(row.get("name"), str)}
    quality_input = _capture_meta(report)
    dynamic: dict[str, Any] = {"material_present": bool(quality_input), "status": "not_supplied"}
    if quality_input:
        quality = evaluate_capture_quality(quality_input)
        dynamic.update(status=quality["dynamic_status"],
                       target_attributed_count=quality["target_attributed_count"],
                       bidirectional_target_count=quality["bidirectional_target_count"],
                       modified_runtime=quality["runtime_variant"] == "modified-runtime",
                       apk_identity_unconfirmed=quality["capture_apk_identity_which"] == "unknown",
                       artifact_provenance_verified=False)
    analysis_status = payload.get("analysis_status")
    return {
        "static": {"analysis_status": analysis_status if isinstance(analysis_status, str) and analysis_status
                   in {"complete", "partial", "failed"} else "unknown"},
        "dynamic": dynamic,
        "web": {"material_present": "web_evidence" in names or meta.get("platform") == "web"
                or isinstance(meta.get("web_har_summary"), Mapping)},
        "build": {"material_present": isinstance(meta.get("build_provenance"), Mapping)},
        "family": {"status": "see_case_level_family_review"},
        "note": "Material presence is not evidence completeness or provider verification.",
    }


def _unsafe_entry(path: Path, root: Path) -> bool:
    """True for a link/reparse point or a path resolving outside ``root``."""
    try:
        if _is_reparse_or_symlink(os.lstat(path)):
            return True
        return not path.resolve(strict=True).is_relative_to(root)
    except (OSError, RuntimeError):
        return True


def _survey_projection(case_dir: Path, inventory: Any, evidence_values: str) -> dict[str, Any]:
    """Project the gate's persisted survey snapshot, bound by the receipt.

    Each non-established row stays one for one with its original survey
    location.  A window reference comes only from a validated capture binding;
    an unbound label is reported as unverified, never as a window.  States
    outside the defined vocabulary (legacy surveys) are projected as
    ``unknown`` with ``source_state_recognized`` false; the row_ref points to
    the original row and the raw label is never echoed.
    """
    phase2 = case_dir / "phase2"
    snapshot, receipt_path = phase2 / "survey.json", phase2 / "gate-receipt.json"
    if not any(os.path.lexists(p) for p in (snapshot, receipt_path)):
        return {"status": "not_supplied"}
    try:
        root = case_dir.resolve(strict=True)
    except (OSError, RuntimeError):
        return {"status": "blocked", "reason": "survey_location_unsafe"}
    if any(_unsafe_entry(p, root) for p in (case_dir, phase2)):
        return {"status": "blocked", "reason": "survey_location_unsafe"}
    present = [p for p in (snapshot, receipt_path) if os.path.lexists(p)]
    if any(_unsafe_entry(p, root) or not p.is_file() for p in present):
        return {"status": "blocked", "reason": "survey_location_unsafe"}
    if not os.path.lexists(receipt_path):
        return {"status": "blocked", "reason": "survey_receipt_unavailable"}
    try:
        receipt, _ = _read_json_bounded(receipt_path, 1024 * 1024, 32)
    except (OSError, UnicodeError, ValueError, OverflowError, RecursionError):
        return {"status": "blocked", "reason": "survey_receipt_invalid"}
    if not isinstance(receipt, Mapping):
        return {"status": "blocked", "reason": "survey_receipt_invalid"}
    declared = "survey_sha256" in receipt or "survey_assessment" in receipt
    bound = (receipt.get("schema_version") == GATE_RECEIPT_SCHEMA_VERSION
             and receipt.get("case_id") == inventory.case_id
             and receipt.get("inventory_fingerprint") == inventory.fingerprint)
    # The gate result is meaningful only after identity binding.  It is
    # checked against the fixed PASS/BLOCKED vocabulary; anything else
    # (including non-string or missing values) fails closed.
    gate_result: str | None = None
    if bound:
        result = receipt.get("result")
        if not isinstance(result, str) or result not in {"PASS", "BLOCKED"}:
            return {"status": "blocked", "reason": "survey_receipt_invalid"}
        gate_result = result

    def with_gate(projection: dict[str, Any]) -> dict[str, Any]:
        # A bound BLOCKED verdict stays explicit next to the survey evidence;
        # it never promotes materials to PASS and never disappears behind a
        # bound-snapshot projection.
        if gate_result == "BLOCKED":
            return {**projection, "gate_result": "BLOCKED"}
        return projection

    if not os.path.lexists(snapshot):
        # A declaration without the snapshot is unavailable evidence, not absence.
        return with_gate({"status": "blocked", "reason": "survey_snapshot_unavailable"} if declared
                         else {"status": "not_supplied"})
    # A bound fresh receipt without a survey supersedes a retained older
    # snapshot; it is left on disk untouched and never parsed.
    if not declared:
        return with_gate({"status": "not_supplied"} if bound
                         else {"status": "blocked", "reason": "survey_snapshot_undeclared"})
    if not bound:
        return {"status": "blocked", "reason": "survey_receipt_unbound"}
    try:
        assessed: SurveyAssessment = load_survey(snapshot, inventory=inventory, case_dir=case_dir)
    except (SurveyError, OSError, UnicodeError, ValueError, OverflowError, RecursionError):
        return {"status": "blocked", "reason": "survey_snapshot_invalid"}
    if (receipt.get("survey_sha256") != assessed.sha256
            or receipt.get("survey_assessment") != assessed.assessment):
        return {"status": "blocked", "reason": "survey_snapshot_unbound"}
    state_counts: dict[str, int] = defaultdict(int)
    rows = []
    for connection in assessed.connections:
        recognized = connection.state in _OBSERVATION_STATES
        state = connection.state if recognized else "unknown"
        state_counts[state] += 1
        ref = assessed.window_ref(connection.capture_window)
        row: dict[str, Any] = {
            "row_ref": connection.location, "state": state,
            "source_state_recognized": recognized,
            "capture_window_recorded": connection.capture_window is not None,
            "capture_window_verified": ref is not None, "capture_window_ref": ref,
        }
        if evidence_values == "raw":
            row["peer"] = connection.peer
            if connection.peer_port is not None:
                row["peer_port"] = connection.peer_port
            # Only a label bound to exactly one registered capture is shown.
            row["capture_window"] = connection.capture_window if ref is not None else None
        rows.append(row)
    return with_gate({
        "status": "bound", "assessment": assessed.assessment, "survey_sha256": assessed.sha256,
        "connection_count": len(rows), "state_counts": dict(sorted(state_counts.items())),
        "connections": rows,
    })


def prepare_case_materials(case_dir: Path, *, coverage: object = None,
                           clue_records: object = None,
                           runs: Sequence[Mapping[str, Any]] = (),
                           evidence_values: str = "omit", max_targets: int = 200) -> dict[str, Any]:
    """Prepare immutable-input-bound material without issuing a report or PASS."""
    if evidence_values not in {"omit", "raw"}:
        raise PreparationError("invalid_evidence_mode")
    if isinstance(max_targets, bool) or not isinstance(max_targets, int) or not 1 <= max_targets <= 200:
        raise PreparationError("invalid_target_budget")
    if (coverage is None) != (clue_records is None):
        raise PreparationError("coverage_and_clues_must_be_paired")
    inventory = build_inventory(case_dir)
    output: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "state": "blocked" if inventory.issues else "review_required",
        "formal_report_generated": False, "provider_identity_verified": False,
        "evidence_values": evidence_values, "inventory_fingerprint": inventory.fingerprint,
        "package_count": len(inventory.packages), "candidate_count": len(inventory.candidates),
        "inventory_issue_codes": sorted({issue.code for issue in inventory.issues}),
        "packages": [], "network_requests": 0,
    }
    if inventory.issues:
        return output
    survey = _survey_projection(case_dir, inventory, evidence_values)
    # Additive only when evidence was actually coalesced or repeated, or when
    # a persisted survey is present; ordinary legacy output stays unchanged.
    keep_locations = ({c.candidate_id for c in inventory.candidates}
                      if survey["status"] != "not_supplied" else inventory.location_candidate_ids())
    if keep_locations:
        output["evidence_locations"] = [
            {"candidate_id": c.candidate_id, "locations": list(c.evidence_locations)}
            for c in inventory.candidates if c.candidate_id in keep_locations
        ]
    if survey["status"] != "not_supplied" or survey.get("gate_result") == "BLOCKED":
        output["survey"] = survey
    if survey["status"] == "blocked" or survey.get("gate_result") == "BLOCKED":
        # A bound BLOCKED receipt is the gate's stable verdict, never promoted
        # to PASS or hidden behind a review_required default.
        output["state"] = "blocked"
    if not inventory.packages:
        output["state"] = "blocked"
        output["inventory_issue_codes"] = ["no_verified_packages"]
        return output
    limits = InventoryLimits()
    remaining_targets = max_targets
    linkage_entries: list[dict[str, Any]] = []
    candidates_by_package = defaultdict(list)
    for candidate in inventory.candidates:
        candidates_by_package[candidate.package_id].append(candidate)
    for number, package in enumerate(inventory.packages, 1):
        package_dir = case_dir / package.directory_name
        manifest, manifest_raw = _read_json_bounded(package_dir / "case-package.json", limits.max_manifest_bytes, 64)
        if not isinstance(manifest, Mapping) or sha256_hex(manifest_raw) != package.manifest_sha256:
            raise PreparationError("manifest_changed_during_preparation")
        report_path = _registered_report_path(package_dir, manifest)
        if report_path is None:
            raise PreparationError("registered_report_missing")
        payload, report_raw = _read_json_bounded(report_path, limits.max_report_bytes, 64)
        if not isinstance(payload, Mapping) or sha256_hex(report_raw) != package.report_sha256:
            raise PreparationError("report_changed_during_preparation")
        entry = manifest_entry(dict(payload), case_id=inventory.case_id)
        entry.update(case_ids=[inventory.case_id], package_ids=[package.package_id],
                     report_bytes_sha256=package.report_sha256, record_state="active")
        linkage_entries.append(entry)
        report = report_from_dict(payload)
        targets, selection = _select_targets_with_stats(report, max(1, remaining_targets))
        if remaining_targets == 0:
            targets = []
        else:
            remaining_targets -= len(targets)
        evidence_index = PackageEvidenceIndex(payload, candidates_by_package[package.package_id])
        plan = project_provider_review([assemble_target_closure(ep) for ep in targets], evidence_values=evidence_values)
        for target, row in zip(targets, plan["targets"], strict=True):
            row["phase1_evidence"] = evidence_index.resolve(target, evidence_values=evidence_values)
        plan["evidence_linkage"] = evidence_index.summary()
        total = selection.get("candidate_total", 0)
        if not isinstance(total, int) or isinstance(total, bool):
            raise PreparationError("invalid_target_selection_count")
        plan["truncated"] = total > len(targets)
        plan["input_target_count"] = total
        output["packages"].append({
            "package_ref": f"package-{number:04d}", "package_id": package.package_id,
            "manifest_sha256": package.manifest_sha256, "report_sha256": package.report_sha256,
            "stage_observations": _stage_observations(payload, report), "provider_review": plan,
        })
    global_targets = [
        {**target, "target_ref": package["package_ref"] + "/" + target["target_ref"]}
        for package in output["packages"] for target in package["provider_review"]["targets"]
    ]
    output["source_worklist"] = build_source_worklist({"targets": global_targets})
    # Reuse the public rule engine, including its weak-anchor exclusions and
    # ownership caps. Large cases need a separately budgeted linkage run;
    # never silently sample them and call the smaller graph complete.
    if 2 <= len(linkage_entries) <= 100:
        output["family_review"] = build_review_groups(linkage_entries, evidence_values=evidence_values)
    else:
        output["family_review"] = {
            "status": "insufficient_samples" if len(linkage_entries) < 2 else "deferred_resource_budget",
            "record_count": len(linkage_entries), "automatic_record_limit": 100,
            "next_action": "use_explicitly_budgeted_corpus_linkage_review",
        }
    if coverage is None or clue_records is None:
        output["coverage"] = {"status": "not_supplied", "next_action": "supply_coverage_and_clue_records"}
    else:
        audit = audit_coverage(inventory, coverage, clue_records)
        output["coverage"] = {
            "status": "structurally_consistent" if audit.ok else "blocked",
            "candidate_count": audit.candidate_count, "covered_count": audit.covered_count,
            "accepted_clue_count": audit.accepted_clue_count, "disposition_counts": audit.disposition_counts,
            "blocker_codes": sorted({issue.code for issue in audit.blockers}),
        }
        if not audit.ok:
            output["state"] = "blocked"
    output["run_review"] = build_run_review(runs, case_id=inventory.case_id, evidence_values=evidence_values)
    output["next_actions"] = ["review_role_specific_provider_evidence", "resolve_coverage_and_run_provenance_gaps",
                              "keep_unresolved_roles_explicit", "stop_before_formal_report"]
    return output

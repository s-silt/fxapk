from __future__ import annotations

import hashlib
import re
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fxapk.core.clue_metrics import ADVICE, POLICY, actor_ref, clue_ref
from fxapk.core.evidence_scope import project_serialized_closure, project_serialized_leads
from fxapk.core.integrity import sha256_canonical_json
from fxapk.core.json_io import JSON_MAX_DEPTH, REPORT_JSON_MAX_BYTES, read_json_bounded
from fxapk.core.observations import instance_anchors
from fxapk.core.recognition_evaluation import CluePrediction
from fxapk.core.upload_config.presentation import filter_serialized_upload_report, project_upload
from fxapk.report.digest import rank_projected_leads


def _tag(data: dict, key: str, fallback: str | None = None) -> str:
    value = data.get(key, fallback)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("report_field_invalid")
    return value


def _actor(row: dict, key: str, role: str) -> str | None:
    value = row.get(key)
    if value is not None and not isinstance(value, str):
        raise ValueError("actor_invalid")
    return actor_ref(row["category"], _tag(row, role + "_role", role), value)


def export_predictions(path: Path) -> dict[str, Any]:
    data, raw = read_json_bounded(path, REPORT_JSON_MAX_BYTES, JSON_MAX_DEPTH)
    if not isinstance(data, dict) or not isinstance(data.get("meta"), dict):
        raise ValueError("report_invalid")
    meta = data["meta"]
    sample = _tag(meta, "sample_sha256")
    provenance = meta.get("tool_version_provenance")
    if not re.fullmatch("[0-9a-f]{64}", sample) or (
        isinstance(provenance, dict) and provenance.get("consistency") == "conflict"
    ):
        raise ValueError("report_identity_invalid")
    rows = data.get("leads", [] if data.get("analysis_status") == "failed" else None)
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise ValueError("leads_invalid")
    status = data.get("analysis_status", "unknown")
    if status not in ("complete", "partial", "failed", "unknown"):
        raise ValueError("analysis_status_invalid")
    if isinstance(provenance, dict) and provenance.get("effective_version", meta["tool_version"]) != meta["tool_version"]:
        raise ValueError("report_identity_invalid")
    header = {
        "policy": POLICY, "sample_sha256": sample, "report_sha256": hashlib.sha256(raw).hexdigest(),
        "tool_version": _tag(meta, "tool_version"), "ruleset_digest": _tag(meta, "ruleset_digest"),
        "analysis_status": status,
    }
    indexed = [dict(r, _evaluation_position=i) for i, r in enumerate(rows)]
    view = filter_serialized_upload_report({**data, "leads": indexed}, project_upload(meta))
    instances = instance_anchors(view["leads"])
    by_position = {r["_evaluation_position"]: instances[id(r)] for r in view["leads"] if id(r) in instances}
    ordered, _ = rank_projected_leads(
        project_serialized_leads(view), view["meta"], project_serialized_closure(view),
    )
    bindings = []
    candidates = []
    seen: set[str] = set()
    for rank, row in enumerate(ordered, 1):
        anchors = by_position.get(row["_evaluation_position"])
        key = clue_ref(sample, _tag(row, "category"), _tag(row, "value"), anchors=anchors)
        if key in seen:
            raise ValueError("ambiguous_clue_ref")
        seen.add(key)
        refs = row["source_refs"]
        binding = {
            "clue_ref": key, "position": row["_evaluation_position"], "rank": rank,
            "sources_sha256": sha256_canonical_json(refs),
        }
        if anchors:
            binding.update(object_ref=clue_ref(sample, row["category"], row["value"]), anchors=list(anchors))
        allowed = bool(refs) and row["evidence_admission"]["state"] == "allowed"
        anchored = allowed and any(
            isinstance(r.get("source"), str) and r["source"].strip()
            and ((isinstance(r.get("location"), str) and r["location"].strip())
                 or (isinstance(r.get("locator"), dict) and r["locator"]))
            for r in refs
        )
        ref = sha256_canonical_json([header, binding]) if anchored else None
        verdict = _tag(row, "predicted_verdict", "valid") if allowed else "unknown"
        owner = _tag(row, "predicted_ownership", "unknown") if allowed else "unknown"
        if verdict not in ("valid", "unknown", "invalid") or owner not in (
            "unknown", "suspect_first_party", "inherited_official", "inherited_third_party", "shared_infrastructure",
        ):
            raise ValueError("prediction_invalid")
        advice = row.get("advice") or None
        if advice is not None and advice not in ADVICE:
            raise ValueError("advice_invalid")
        candidate = CluePrediction(
            key, sample, verdict, owner, ref, _actor(row, "subject", "subject"),
            _actor(row, "where_to_request", "recipient"), advice,
        )
        candidates.append(asdict(candidate))
        bindings.append({**binding, "reason": "bound" if ref else "location_missing" if allowed else "not_admitted"})
    return {**header, "candidates": candidates, "bindings": bindings, "withdrawn": len(rows) - len(candidates)}


def replay_predictions(
    document: object, report: Path | None,
) -> tuple[tuple[CluePrediction, ...], frozenset[str], str | None, str]:
    if not isinstance(document, dict) or not isinstance(document.get("candidates"), list):
        raise ValueError("predictions_invalid")
    exported = set(document) != {"candidates"}
    if exported and document.get("policy") != POLICY:
        raise ValueError("policy_mismatch")
    rows = []
    for row in document["candidates"]:
        if (not isinstance(row, dict)
                or not all(isinstance(row.get(k), str) for k in (
                    "clue_ref", "subject_sha256", "predicted_verdict", "predicted_ownership"
                ))):
            raise ValueError("predictions_invalid")
        rows.append(CluePrediction(**row))
    if report is None:
        return tuple(rows), frozenset(), None, "unverified"
    actual = export_predictions(report)
    if exported and sha256_canonical_json(document) != sha256_canonical_json(actual):
        raise ValueError("report_binding_mismatch")
    if not exported and any(c.subject_sha256 != actual["sample_sha256"] for c in rows):
        raise ValueError("sample_mismatch")
    matched = frozenset(
        c.evidence_ref for c, original in zip(rows, actual["candidates"])
        if c.evidence_ref and asdict(c) == original
    )
    if len(rows) != len(actual["candidates"]) or actual["analysis_status"] != "complete":
        matched = frozenset()
    return tuple(rows), matched, actual["sample_sha256"], actual["analysis_status"]

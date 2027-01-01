from __future__ import annotations

import re
from collections import Counter
from typing import Any

from fxapk.core.integrity import sha256_canonical_json
from fxapk.core.models import ADVICE_INVESTIGATE, ADVICE_REVIEW, ADVICE_SKIP
from fxapk.core.recognition_evaluation import ClueCandidate, CluePrediction, RecognitionEvaluationError, evaluate_clues
from fxapk.core.recognition_labels import RecognitionLabelRecord, RecognitionLabelSet
from fxapk.core.recognition_training import SplitManifest

POLICY = "clue-evaluation-v2.0"
ADVICE = (ADVICE_INVESTIGATE, ADVICE_REVIEW, ADVICE_SKIP)
EXTERNAL = ("gold_external", "adversarial")


def clue_ref(sample: str, category: str, value: str, *, anchors: tuple[str, ...] | None = None) -> str:
    if not all(isinstance(s, str) and s.strip() for s in (sample, category, value)):
        raise ValueError("identity_invalid")
    if anchors is not None:
        from fxapk.core.observations import instance_ref

        return instance_ref(sample, category, value, anchors)
    return sha256_canonical_json(["clue-v2", sample, category, value])


def actor_ref(category: str, role: str, name: str | None) -> str | None:
    if name is None or not name.strip():
        return None
    return sha256_canonical_json(["actor-v2", category, role, name.strip()])


def external(record: RecognitionLabelRecord) -> bool:
    return (
        record.layer in EXTERNAL and record.author_kind == "human"
        and record.label_lineage == "queue-external" and "independent-review" in record.label_basis
        and bool(record.evidence_ref and record.sample_sha256)
    )


def _outcome(actual: str | None, predicted: str | None) -> str:
    if actual is None:
        return "unlabeled"
    if predicted is None:
        return "abstain"
    return "hit" if predicted == actual else "wrong"


def _validity(actual: str | None, predicted: str) -> str:
    if actual is None:
        return "unlabeled"
    if actual == "unknown":
        return "truth_unknown"
    if predicted == "unknown":
        return "abstain"
    if predicted == "valid":
        return "true_positive" if actual == "valid" else "false_positive"
    return "false_negative" if actual == "valid" else "true_negative"


def _ownership(gold: RecognitionLabelRecord | None, predicted: str) -> str:
    if gold is None or gold.verdict != "valid":
        return "not_applicable"
    if gold.ownership == "unknown":
        return "unknown_retained" if predicted == "unknown" else "unsupported"
    return _outcome(gold.ownership, None if predicted == "unknown" else predicted)


def evaluate_clues_v2(
    labels: RecognitionLabelSet, manifest: SplitManifest, split: str, candidates: tuple[ClueCandidate, ...],
    *, top_n: int, layers: tuple[str, ...], resolved: frozenset[str] = frozenset(),
    verified_labels: frozenset[str] = frozenset(), sample: str | None = None,
) -> dict[str, Any]:
    try:
        legacy = evaluate_clues(labels, manifest, split, candidates, top_n=top_n, layers=layers)
    except RecognitionEvaluationError as exc:
        raise ValueError(exc.reason_code) from exc
    members = {s for unit in manifest.splits[split] for s in unit.members}
    if sample is not None:
        if sample not in members or any(c.subject_sha256 != sample for c in candidates):
            raise ValueError("sample_mismatch")
        members = {sample}
    by_ref: dict[str, RecognitionLabelRecord] = {}
    for record in labels.effective:
        if record.kind != "clue_judgment" or record.layer not in layers or not record.clue_ref:
            continue
        if record.clue_ref in by_ref:
            raise ValueError("conflicting_labels")
        by_ref[record.clue_ref] = record
    predictions = tuple(
        c if isinstance(c, CluePrediction) else CluePrediction(
            c.clue_ref, c.subject_sha256, c.predicted_verdict, c.predicted_ownership, c.evidence_ref,
        )
        for c in candidates
    )
    for c in predictions:
        if not c.clue_ref.strip() or (c.advice is not None and c.advice not in ADVICE):
            raise ValueError("candidate_invalid")
        for ref in (c.subject_ref, c.recipient_ref):
            if ref is not None and (not isinstance(ref, str) or not re.fullmatch("[0-9a-f]{64}", ref)):
                raise ValueError("actor_ref_invalid")
        gold = by_ref.get(c.clue_ref)
        if gold is not None and gold.sample_sha256 not in (None, c.subject_sha256):
            raise ValueError("label_sample_mismatch")
    targets = {k for k, g in by_ref.items() if g.sample_sha256 in members and g.verdict == "valid"}
    selected = predictions[:top_n]
    rows: list[dict[str, Any]] = []
    found: set[str] = set()
    used: list[RecognitionLabelRecord] = []
    for rank, c in enumerate(selected, 1):
        gold = by_ref.get(c.clue_ref)
        if gold is not None:
            used.append(gold)
        validity = _validity(gold.verdict if gold else None, c.predicted_verdict)
        ownership = _ownership(gold, c.predicted_ownership)
        if validity == "true_positive" and c.clue_ref in targets:
            found.add(c.clue_ref)
        rows.append({
            "rank": rank, "id": sha256_canonical_json([c.subject_sha256, c.clue_ref]),
            "predicted_verdict": c.predicted_verdict, "predicted_ownership": c.predicted_ownership,
            "subject_ref": c.subject_ref, "recipient_ref": c.recipient_ref, "advice_value": c.advice,
            "validity": validity, "ownership": ownership,
            "subject": _outcome(gold.subject_ref if gold else None, c.subject_ref),
            "recipient": _outcome(gold.recipient_ref if gold else None, c.recipient_ref),
            "advice": _outcome(gold.advice if gold else None, c.advice),
            "actionable": c.advice == ADVICE_INVESTIGATE,
            "predicted_valid": c.predicted_verdict == "valid",
            "evidence": "resolved" if c.evidence_ref and c.evidence_ref in resolved else "unresolved",
            "label_binding": "missing" if not gold else "bound" if gold.sample_sha256 else "unbound",
        })
    val = Counter(r["validity"] for r in rows)
    own = Counter(r["ownership"] for r in rows)
    labeled = len(used)
    classified = labeled - val["truth_unknown"] - val["abstain"]
    known = own["hit"] + own["wrong"] + own["abstain"]
    metrics: dict[str, Any] = {
        "returned": len(candidates), "selected": len(rows), "labeled": labeled,
        "truth_unknown": val["truth_unknown"], "abstained": val["abstain"],
        "unlabeled_count": val["unlabeled"], "target_count": len(targets), "missed_count": len(targets - found),
        "ownership_unsupported": own["unsupported"],
        "actionable": sum(r["actionable"] for r in rows),
        "wrong_recipient": sum(r["actionable"] and r["recipient"] == "wrong" for r in rows),
        **{k: val[k] for k in ("true_positive", "false_positive", "false_negative", "true_negative")},
    }
    ratios: dict[str, dict[str, int]] = {}

    def ratio(key: str, num: int, den: int) -> None:
        ratios[key] = {"numerator": num, "denominator": den}
        metrics[key] = num / den if den else None

    ratio("strict_joint", sum(r["validity"] == "true_positive" and r["ownership"] == "hit" for r in rows), labeled)
    ratio("validity_precision", val["true_positive"], val["true_positive"] + val["false_positive"])
    ratio("validity_coverage", classified, labeled - val["truth_unknown"])
    ratio("validity_accuracy", val["true_positive"] + val["true_negative"], classified)
    ratio("ownership_hit", own["hit"], known)
    ratio("ownership_error", own["wrong"], known)
    ratio("ownership_abstain", own["abstain"], known)
    ratio("unknown_retention", own["unknown_retained"], own["unknown_retained"] + own["unsupported"])
    ratio("unlabeled", val["unlabeled"], len(rows))
    ratio("target_recall", len(found), len(targets))
    ratio("evidence_resolved", sum(r["evidence"] == "resolved" for r in rows), len(rows))
    for key in ("subject", "recipient", "advice"):
        ratio(key + "_hit", sum(r[key] == "hit" for r in rows), sum(r[key] != "unlabeled" for r in rows))

    scoped = [g for g in by_ref.values() if g.sample_sha256 in members]
    eligible = (
        legacy.provenance.promotion_eligible and bool(classified) and len(used) == len(rows)
        and all(external(g) and g.record_id in verified_labels for g in [*used, *scoped])
        and all(g.sample_sha256 is not None for g in by_ref.values())
        and metrics["evidence_resolved"] == 1
    )
    return {
        "policy": POLICY, "top_n": top_n, "metrics": metrics, "ratios": ratios, "rows": rows,
        "undefined": sorted(k for k in ratios if metrics[k] is None),
        "missed": sorted(sha256_canonical_json([by_ref[k].sample_sha256, k]) for k in targets - found),
        "provenance": {"promotion_eligible": eligible, "evaluated_count": labeled,
                       "layers_used": legacy.provenance.layers_used, "lineages_used": legacy.provenance.lineages_used,
                       "ranking_or_advice_change_eligible": False},
    }

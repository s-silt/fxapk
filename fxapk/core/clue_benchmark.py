from __future__ import annotations

import math
import random
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from typing import Any

from fxapk.core.clue_metrics import POLICY, evaluate_clues_v2, external
from fxapk.core.integrity import sha256_canonical_json
from fxapk.core.recognition_evaluation import CluePrediction
from fxapk.core.recognition_labels import RecognitionLabelSet
from fxapk.core.recognition_training import SplitManifest

SPLITS = ("test_temporal_seen", "test_unseen_family", "test_adversarial")
MODES = ("offline", "supplemented")
SIDES = ("base", "candidate")
LAYERS = ("gold_external", "adversarial", "gold_internal", "silver")
WINDOWS = ("top5", "primary", "all")
_RATES = ("strict_joint", "target_recall", "ownership_hit", "ownership_error", "validity_coverage",
          "validity_precision", "unknown_retention", "unlabeled", "subject_hit", "recipient_hit",
          "advice_hit", "evidence_resolved")
_TRIALS = 2000


def validate_protocol(protocol: dict) -> None:
    required = {"population", "versions", "top_n", "stopping_rule"}
    if set(protocol) not in (required, required | {"criteria"}):
        raise ValueError("protocol_fields")
    if protocol["population"] not in ("synthetic", "internal", "external"):
        raise ValueError("population_invalid")
    if type(protocol["top_n"]) is not int or protocol["top_n"] < 1:
        raise ValueError("top_n_invalid")
    if not isinstance(protocol["stopping_rule"], str) or not protocol["stopping_rule"].strip():
        raise ValueError("stopping_rule_missing")
    versions = protocol["versions"]
    if not isinstance(versions, dict) or set(versions) != set(SIDES):
        raise ValueError("versions_missing")
    for version in versions.values():
        if (not isinstance(version, dict) or set(version) != {"revision", "tool_version", "ruleset_digest"}
                or not all(isinstance(x, str) and x.strip() for x in version.values())
                or not re.fullmatch("(?:[0-9a-f]{40}|[0-9a-f]{64})", version["revision"])):
            raise ValueError("version_invalid")
    if "criteria" in protocol:
        limits = protocol["criteria"]
        if not isinstance(limits, dict) or set(limits) != {
            "primary", "min_coverage", "max_recall_loss", "min_units",
        }:
            raise ValueError("criteria_invalid")
        if limits["primary"] not in ("strict_joint", "target_recall", "ownership_hit"):
            raise ValueError("primary_invalid")
        if type(limits["min_units"]) is not int or limits["min_units"] < 2:
            raise ValueError("min_units_invalid")
        for name in ("min_coverage", "max_recall_loss"):
            if type(limits[name]) not in (int, float) or not 0 <= limits[name] <= 1:
                raise ValueError("limit_invalid")


def freeze(
    manifest: SplitManifest, digest: str, labels: RecognitionLabelSet, verified: frozenset[str],
    protocol: dict, catalog_count: int, evidence_digest: str | None,
) -> dict:
    validate_protocol(protocol)
    members = {s: (split, u.unit_id) for split in SPLITS for u in manifest.splits[split] for s in u.members}
    all_samples = {s for group in manifest.splits.values() for u in group for s in u.members}
    if not members:
        raise ValueError("empty_test")
    truth = [r for r in labels.effective if r.kind == "clue_judgment"]
    if any(r.sample_sha256 not in all_samples for r in truth):
        raise ValueError("unbound_target")
    selected = [r for r in truth if r.sample_sha256 in members]
    if protocol["population"] == "external" and any(not external(r) for r in selected):
        raise ValueError("non_independent_labels")
    pending = [r for r in labels.active if r.kind == "clue_judgment" and r.status == "proposed"]
    disputed = [r for r in labels.records if r.kind == "clue_judgment" and r.sample_sha256 in members
                and (r.status != "confirmed" or r.verdict == "unknown" or r.supersedes)]
    labeled = {r.sample_sha256 for r in selected}
    counts = {
        "catalog_rows": catalog_count, "unique_samples": len(all_samples),
        "samples": len(members), "units": len(set(members.values())),
        "excluded_inactive": manifest.excluded_row_count,
        "excluded_train": sum(len(u.members) for u in manifest.train),
        "excluded_calibration": sum(len(u.members) for u in manifest.calibration),
        "unlabeled_samples": len(set(members) - labeled),
        "positive": sum(r.verdict == "valid" for r in selected),
        "negative": sum(r.verdict == "invalid" for r in selected),
        "unknown": sum(r.verdict == "unknown" for r in selected),
        "unresolved": sum(r.record_id not in verified for r in selected),
        "proposed": sum(r.sample_sha256 in members for r in pending),
        "adjudicated": sum(bool(r.supersedes) for r in selected),
        "superseded": sum(r.status == "superseded" for r in disputed),
        "rejected": sum(r.status == "rejected" for r in disputed),
    }
    return {
        "policy": POLICY, "manifest_digest": digest, "labels_digest": manifest.labels_digest,
        "evidence_digest": evidence_digest, "protocol": protocol, "counts": counts,
        "verified_digest": sha256_canonical_json(sorted(verified)),
        "review_reasons": dict(Counter(sha256_canonical_json(reason) for r in disputed for reason in r.reason_codes)),
        "strata": {name: {"units": len(units), "samples": sum(len(u.members) for u in units)}
                   for name, units in manifest.splits.items()},
        "unit_map_digest": sha256_canonical_json(members),
        "targets_digest": sha256_canonical_json(sorted((r.sample_sha256, r.clue_ref) for r in selected)),
        "cross_split_duplicates": 0, "resampling": {"unit": "split_unit", "seed": 0, "trials": _TRIALS},
        "ranking_or_advice_change_eligible": False,
    }


def _score(
    manifest: SplitManifest, labels: RecognitionLabelSet, sample: str, split: str, top_n: int,
    entry: dict, export: Callable[[str], dict],
) -> tuple[dict, dict]:
    state = entry["status"]
    predictions: tuple[CluePrediction, ...] = ()
    outputs: dict[str, Any] = {"status": state, "report_sha256": entry.get("sha256")}
    if state in ("complete", "partial"):
        data = export(entry["report"])
        identity = data["sample_sha256"], data["tool_version"], data["ruleset_digest"], data["report_sha256"]
        if identity != (sample, entry["version"]["tool_version"], entry["version"]["ruleset_digest"], entry["sha256"]):
            raise ValueError("run_identity_mismatch")
        if data["analysis_status"] != state:
            raise ValueError("analysis_status_mismatch")
        predictions = tuple(CluePrediction(**c) for c in data["candidates"])
        objects = {b["object_ref"] for b in data.get("bindings", []) if "object_ref" in b}
        if objects:
            unbound = objects.intersection(
                r.clue_ref for r in labels.effective if r.kind == "clue_judgment" and r.layer in LAYERS
                and r.sample_sha256 in (sample, None)
            )
            if unbound:
                outputs["unbound_object_labels"] = sorted(unbound)
    resolved = frozenset(r.evidence_ref for r in predictions if r.evidence_ref)
    full: dict[str, Any] = {"status": state}
    for name, n in zip(WINDOWS, (5, top_n, max(len(predictions), 1)), strict=True):
        result = evaluate_clues_v2(
            labels, manifest, split, predictions, sample=sample, top_n=n, layers=LAYERS, resolved=resolved,
        )
        if state == "missing":
            result["metrics"]["missing_targets"] = result["metrics"]["target_count"]
            result["metrics"]["target_recall"] = None
            result["metrics"]["missed_count"] = 0
            result["ratios"]["target_recall"] = {"numerator": 0, "denominator": 0}
            result["missed"] = []
        outputs[name] = {k: result[k] for k in ("metrics", "ratios")}
        if name == "primary":
            outputs.update(rows=result["rows"], missed=result["missed"])
        elif name == "all":
            full.update(rows=result["rows"], missed=result["missed"])
    return outputs, full


def _changes(left: dict, right: dict, reviews: dict) -> list[dict]:
    def index(side: dict) -> dict:
        return {row["id"]: row for row in side["rows"]}

    a, b = index(left), index(right)
    left_missed, right_missed = set(left["missed"]), set(right["missed"])
    keys = set(a) | set(b) | left_missed | right_missed | set(reviews)
    changes = []
    for k in sorted(keys):
        old, new = a.get(k, {}), b.get(k, {})
        signals = []
        before = old.get("validity") == "true_positive"
        after = new.get("validity") == "true_positive"
        if "missing" in (left["status"], right["status"]):
            signals.append("material_gap")
        else:
            if before != after:
                signals.append("true_positive_added" if after else "target_lost")
            if k in left_missed and k in right_missed:
                signals.append("missed_both")
            if old.get("ownership") == "hit" and new.get("ownership") != "hit":
                signals.append("known_owner_lost")
            if old.get("ownership") != "wrong" and new.get("ownership") == "wrong":
                signals.append("new_ownership_error")
            if new.get("actionable") and new.get("recipient") == "wrong" and not (
                old.get("actionable") and old.get("recipient") == "wrong"
                and old.get("recipient_ref") == new.get("recipient_ref")
            ):
                signals.append("new_wrong_recipient")
            if old.get("subject") != "wrong" and new.get("subject") == "wrong":
                signals.append("new_wrong_subject")
            if new.get("validity") == "abstain" or new.get("ownership") == "abstain":
                signals.append("abstained")
        if old != new or signals or k in reviews:
            changes.append({"id": k, "signals": signals, "old": old, "new": new, "reviews": reviews.get(k, [])})
    return changes


def _rate(num: int, den: int) -> dict:
    return {"numerator": num, "denominator": den, "value": num / den if den else None}


def _aggregate(samples: list[dict], side: str, window: str) -> dict:
    totals: dict[str, Any] = {}
    for rate in (*_RATES, "successful_recall"):
        source = "target_recall" if rate == "successful_recall" else rate
        values = [item[side][window]["ratios"][source] for item in samples
                  if rate != "successful_recall" or item[side]["status"] == "complete"]
        totals[rate] = _rate(sum(v["numerator"] for v in values), sum(v["denominator"] for v in values))
    for key in ("returned", "selected", "actionable", "wrong_recipient", "missed_count", "missing_targets"):
        totals[key] = sum(item[side][window]["metrics"].get(key, 0) for item in samples)
    for state in ("complete", "partial", "failed", "missing"):
        totals[state] = sum(item[side]["status"] == state for item in samples)
    totals["coverage"] = _rate(totals["complete"], len(samples))
    return totals


def _paired(samples: list[dict], metric: str) -> dict:
    units: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    for sample in samples:
        if "missing" in (sample["base"]["status"], sample["candidate"]["status"]):
            continue
        pair = units[sample["unit_id"]]
        for i, side in enumerate(SIDES):
            item = sample[side]["primary"]["ratios"][metric]
            pair[i * 2] += item["numerator"]
            pair[i * 2 + 1] += item["denominator"]

    def delta(rows: list[list[int]]) -> float | None:
        a, b, c, d = (sum(col) for col in zip(*rows, strict=True))
        return c / d - a / b if b and d else None

    data = [units[k] for k in sorted(units)]
    estimate = delta(data) if data else None
    result: dict[str, Any] = {"value": estimate, "units": len(data), "interval95": None, "valid_draws": 0}
    if estimate is None or len(data) < 2:
        return result
    rng = random.Random(0)
    draws = sorted(value for _ in range(_TRIALS)
                   if (value := delta(rng.choices(data, k=len(data)))) is not None)
    result["valid_draws"] = len(draws)
    if len(draws) >= 0.95 * _TRIALS:
        result["interval95"] = [draws[math.floor(.025 * len(draws))], draws[math.ceil(.975 * len(draws)) - 1]]
    return result


def _group(samples: list[dict], primary: str) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "units": len({c["unit_id"] for c in samples}), "samples": len(samples),
    }
    for name in WINDOWS:
        summary[name] = {side: _aggregate(samples, side, name) for side in SIDES}
    summary["primary"]["delta"] = {key: _paired(samples, key) for key in sorted({primary, "strict_joint", "target_recall"})}
    return summary


def _decision(seal: dict, groups: dict, engineering: dict) -> dict:
    protocol = seal["protocol"]
    population = protocol["population"]
    if population != "external":
        return {"status": population, "improvement": None}
    limits = protocol.get("criteria")
    if not limits:
        return {"status": "observations_only", "improvement": None}
    reasons = []
    for gap in ("unresolved", "proposed", "unlabeled_samples"):
        if seal["counts"][gap]:
            reasons.append(gap)
    for mode in MODES:
        for split in (*SPLITS, "overall"):
            block = groups[mode].get(split)
            if not block:
                reasons.append(f"{mode}/{split}/empty")
                continue
            window = block["primary"]
            delta = window["delta"][limits["primary"]]
            if delta["units"] < limits["min_units"] or delta["interval95"] is None:
                reasons.append(f"{mode}/{split}/insufficient")
            if any(window[side]["coverage"]["value"] < limits["min_coverage"] for side in SIDES):
                reasons.append(f"{mode}/{split}/coverage")
            recall = window["delta"]["target_recall"]["interval95"]
            if not recall or recall[0] < -limits["max_recall_loss"]:
                reasons.append(f"{mode}/{split}/recall")
            if split == "overall" and delta["interval95"] and delta["interval95"][0] <= 0:
                reasons.append(f"{mode}/uncertain_gain")
    if engineering["status"] != "pass":
        reasons.append("engineering_review")
    if engineering["identical_material_reports"]:
        reasons.append("identical_material_reports")
    return {"status": "observations_only" if reasons else "supported", "reasons": reasons,
            "improvement": None if reasons else True}


def compare_runs(
    seal: dict, labels: RecognitionLabelSet, manifest: SplitManifest, runs: dict,
    export: Callable[[str], dict], reviews: dict,
) -> dict:
    protocol = seal["protocol"]
    expected = {s: (split, unit.unit_id) for split in SPLITS for unit in manifest.splits[split] for s in unit.members}
    entries = {}
    if set(runs) != {"entries"} or not isinstance(runs["entries"], list):
        raise ValueError("runs_invalid")
    for row in runs["entries"]:
        if not isinstance(row, dict):
            raise ValueError("run_invalid")
        fields = {"sample_sha256", "side", "mode", "status", "revision"}
        if row["status"] in ("complete", "partial"):
            fields.update({"report", "sha256"})
        elif row["status"] not in ("failed", "missing"):
            raise ValueError("status_invalid")
        if set(row) != fields:
            raise ValueError("run_fields")
        key = row["sample_sha256"], row["mode"], row["side"]
        version = protocol["versions"][row["side"]]
        if row["revision"] != version["revision"] or key in entries:
            raise ValueError("run_key_mismatch")
        entries[key] = {**row, "version": version}
    if set(entries) != {(s, m, side) for s in expected for m in MODES for side in SIDES}:
        raise ValueError("run_coverage_mismatch")

    groups = {}
    samples = []
    worst = {}
    totals: Counter[str] = Counter()
    primary = protocol.get("criteria", {}).get("primary", "strict_joint")
    for mode in MODES:
        strata: dict[str, list[dict]] = defaultdict(list)
        for sample, (split, unit) in sorted(expected.items()):
            item: dict[str, Any] = {"sample_sha256": sample, "unit_id": unit, "split": split, "mode": mode}
            full: dict[str, dict] = {}
            for side in SIDES:
                item[side], full[side] = _score(
                    manifest, labels, sample, split, protocol["top_n"], entries[sample, mode, side], export,
                )
            left, right = item["base"], item["candidate"]
            totals["unbound_object_labels"] += len(
                set(left.get("unbound_object_labels", ())).union(right.get("unbound_object_labels", ()))
            )
            pair_key = (sample, left["report_sha256"], right["report_sha256"])
            compared = _changes(full["base"], full["candidate"], reviews.get(pair_key, {}))
            item["status_changed"] = left["status"] != right["status"]
            item["changes"] = [row for row in compared if row["old"] != row["new"]]
            item["shared_gaps"] = [row for row in compared if row["old"] == row["new"] and row["signals"]]
            item["unchanged_reviews"] = [
                {"id": row["id"], "reviews": row["reviews"]} for row in compared
                if row["old"] == row["new"] and row["reviews"] and not row["signals"]
            ]
            totals.update(reason for change in item["changes"] for reason in change["signals"])
            strata[split].append(item)
            strata["overall"].append(item)
            samples.append(item)
        groups[mode] = {split: _group(rows, primary) for split, rows in strata.items()}
        deltas = {k: g["primary"]["delta"][primary]["value"] for k, g in groups[mode].items()
                  if k != "overall" and g["primary"]["delta"][primary]["value"] is not None}
        worst[mode] = min(deltas, key=lambda k: (deltas[k], k)) if deltas else None

    assigned = {(s["sample_sha256"], s["base"]["report_sha256"], s["candidate"]["report_sha256"]) for s in samples}
    if set(reviews) - assigned:
        raise ValueError("review_binding_mismatch")
    engineering = {
        "new_wrong_recipients": totals["new_wrong_recipient"], "new_ownership_errors": totals["new_ownership_error"],
        "new_wrong_subjects": totals["new_wrong_subject"], "lost_targets": totals["target_lost"],
        "lost_confirmed_owners": totals["known_owner_lost"], "added_targets": totals["true_positive_added"],
    }
    if totals["unbound_object_labels"]:
        engineering["unbound_object_labels"] = totals["unbound_object_labels"]
    needs_review = any(v for k, v in engineering.items() if k != "added_targets")
    review_states = Counter(r["status"] for pairs in reviews.values() for items in pairs.values() for r in items)
    needs_review = needs_review or bool(review_states["reject"] or review_states["pending"])
    incomplete = sum(case[side]["status"] != "complete" for case in samples for side in SIDES)
    empty = sum(case[side]["primary"]["metrics"]["selected"] == 0 for case in samples for side in SIDES)
    unassessed = any(
        group["overall"]["primary"][side]["validity_coverage"]["value"] in (None, 0)
        for group in groups.values() for side in SIDES
    )
    status = "review" if needs_review else "insufficient" if unassessed else "pass"
    reports = {(s["sample_sha256"], s["mode"], side): s[side]["report_sha256"] for s in samples for side in SIDES}
    reused = sum(
        reports[s, "offline", side] is not None and reports[s, "offline", side] == reports[s, "supplemented", side]
        for s in expected for side in SIDES
    )
    engineering_result = {
        **engineering, "status": status, "incomplete_runs": incomplete, "empty_runs": empty,
        "review_states": dict(review_states), "identical_material_reports": reused,
    }
    return {
        "policy": POLICY, "samples": samples, "groups": groups, "worst_group": worst,
        "engineering": engineering_result, "real_effect": _decision(seal, groups, engineering_result),
        "ranking_or_advice_change_eligible": False,
    }

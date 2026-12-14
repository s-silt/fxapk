"""Finite Boolean models and production cross-checks for WK01 §4.

The split property is an evaluation protocol only: fxapk has no traffic-session
trainer. Production checks instantiate the other predicates on synthetic inputs;
the SMT checks do not prove the Python implementations beyond these inputs.
"""

from __future__ import annotations

import hashlib
import json
from itertools import product
from pathlib import Path
from typing import Any

import pytest

from fxapk.core import runtime_inventory
from fxapk.core.closure.gates import evaluate_capture_quality
from fxapk.core.closure.layers import assemble_target_closure
from fxapk.core.models import Endpoint
from fxapk.dynamic.capture_safety import compare_rounds
from fxapk.dynamic.runtime_evidence import AttributionVerdict, verdict_for_endpoint

z3 = pytest.importorskip("z3", reason="formal checks require z3-solver")


def _prove(*constraints: Any) -> None:
    solver = z3.Solver()
    solver.add(*constraints)
    verdict = solver.check()
    assert verdict == z3.unsat, solver.model() if verdict == z3.sat else verdict


def _matches(symbols: tuple[Any, ...], expression: Any, values: tuple[bool, ...], actual: bool) -> None:
    solved = z3.simplify(z3.substitute(expression, *zip(symbols, map(z3.BoolVal, values))))
    assert (z3.is_true(solved) if actual else z3.is_false(solved))


def _round(tmp_path: Path, kind: str, sha: str | None, *, similar: bool) -> dict[str, Any]:
    raw = b"synthetic comparison assessment"
    receipt = tmp_path / "assessment.json"
    receipt.write_bytes(raw)
    return {
        "kind": kind,
        "round": kind,
        "status": "done",
        "original_sample_sha256": sha,
        "artifact_verified": True,
        "package_matches": True,
        "identity_which": "original",
        "output_dir": str(tmp_path),
        "static_dynamic_similarity": 1.0 if similar else 0.0,
        "capture_safety": {
            "target_foreground_confirmed": True,
            "onboarding": "passed",
            "network": "passed",
            "conditions": dict.fromkeys(
                ("action_plan_sha256", "initial_state_sha256", "environment_sha256"), "d" * 64
            ),
            "assessment_evidence": [{"path": receipt.name, "sha256": hashlib.sha256(raw).hexdigest()}],
        },
    }


def test_01_similarity_never_substitutes_for_original_apk_hash(tmp_path: Path) -> None:
    bound, similar = z3.Bools("apk_hash_matches static_dynamic_similar")
    eligible = z3.And(bound, z3.Or(similar, z3.Not(similar)))
    _prove(eligible, z3.Not(bound), similar)
    base = _round(tmp_path, "pcap", "a" * 64, similar=True)
    for recorded_sha, hint in product(("a" * 64, "b" * 64, None), (False, True)):
        other = _round(tmp_path, "instrumented", recorded_sha, similar=hint)
        outcome = compare_rounds([base, other])["comparisons"][0]
        _matches((bound, similar), eligible, (recorded_sha == base["original_sample_sha256"], hint),
                 outcome["status"] == "no_reported_regression")
        if recorded_sha != base["original_sample_sha256"]:
            assert "same_original_sample_not_verified" in outcome["gaps"]


def test_02_session_holdout_reference_contract() -> None:
    # Session membership is an evaluation protocol, not a claim about a trainer in fxapk.
    session_a, session_b = z3.Ints("train_session test_session")
    held_out_session = z3.Function("held_out_session", z3.IntSort(), z3.BoolSort())
    _prove(z3.Not(held_out_session(session_a)), held_out_session(session_b), session_a == session_b)
    for train, test in (({"s1", "s2"}, {"s3"}), ({"s1", "s2"}, {"s2", "s3"})):
        solver = z3.Solver()
        held_out = z3.Int("held_out")
        codes = {name: i for i, name in enumerate(sorted(train | test))}
        solver.add(z3.Or(*(held_out == codes[key] for key in train)))
        solver.add(z3.Or(*(held_out == codes[key] for key in test)))
        assert (solver.check() == z3.unsat) == train.isdisjoint(test)


def test_03_unevaluated_traffic_does_not_support_empty_traffic_claim() -> None:
    evaluated, observed = z3.Bools("traffic_evaluated traffic_seen")
    may_report_observed_empty = z3.And(evaluated, z3.Not(observed))
    _prove(may_report_observed_empty, z3.Not(evaluated))
    for was_evaluated, was_observed in product((False, True), repeat=2):
        report = evaluate_capture_quality({
            "floor_parse_status": "ok" if was_evaluated else "parse_error",
            "business_candidate_count": int(was_observed),
        })
        _matches((evaluated, observed), may_report_observed_empty, (was_evaluated, was_observed),
                 report["reason"] == "no target business candidate observed")
        if not was_evaluated and not was_observed:
            assert "does not imply zero traffic" in str(report["reason"])


def test_04_matching_fingerprints_cannot_override_uid_gate() -> None:
    uid_matches, same_hint = z3.Bools("uid_matches same_network_fingerprint")
    target = z3.And(uid_matches, z3.Or(same_hint, z3.Not(same_hint)))
    _prove(target, z3.Not(uid_matches), same_hint)
    ip = "192.0.2.17"
    for matches, hint in product((False, True), repeat=2):
        rows = {f"tcp/{ip}:443": {"is_target_app": matches, "protocol_shape_candidate": hint}}
        observed = verdict_for_endpoint(rows, "tcp", ip, 443)
        _matches((uid_matches, same_hint), target, (matches, hint), observed is AttributionVerdict.TARGET)


def test_05_shared_infrastructure_cannot_claim_operator() -> None:
    shared, corroborated = z3.Bools("shared_infrastructure independent_operator_evidence")
    operator = z3.And(corroborated, z3.Or(shared, z3.Not(shared)))
    _prove(shared, z3.Not(corroborated), operator)
    for present in (False, True):
        enrichment = {"asn": {"asn": "AS64500", "org": "Synthetic Hosting"}} if present else {}
        target = assemble_target_closure(Endpoint(kind="ip", value="192.0.2.17", enrichment=enrichment))
        assert target["actual_service_operator"] == {"status": "unknown", "evidence": {}}


def test_06_modified_runtime_is_not_original_evidence() -> None:
    modified, attributed, strict = z3.Bools("runtime_modified target_attributed strict_unmodified")
    complete = z3.And(attributed, z3.Or(z3.Not(strict), z3.Not(modified)))
    # Invariant A: under strict_unmodified=True, modified-runtime can NEVER reach complete (UNSAT).
    _prove(complete, strict, modified)
    # Invariant B: without target attribution, complete is UNSAT under both strict modes.
    _prove(complete, z3.Not(attributed))
    for changed, has_target, is_strict in product((False, True), repeat=3):
        variant = "modified-runtime" if changed else "original-runtime"
        outcome = evaluate_capture_quality(
            {
                "target_attributed_count": int(has_target),
                "business_candidate_count": 1,
                "bidirectional_target_count": int(has_target),
                "capture_apk_identity_which": "original",
                "runtime_variant": variant,
            },
            strict_unmodified_closure=is_strict,
        )
        # Audit preservation: modified-runtime is ALWAYS preserved verbatim, never relabeled original.
        assert outcome["runtime_variant"] == variant
        _matches(
            (modified, attributed, strict),
            complete,
            (changed, has_target, is_strict),
            outcome["dynamic_status"] == "complete",
        )


def _inventory(meta: dict[str, Any], *, values: tuple[str, ...] = (), success: bool = True) -> dict[str, object]:
    result = runtime_inventory.build_inventory(
        meta, source="pcap", endpoint_values=values, domain_values=(),
        parse_status="ok" if success else "parse_error",
    )
    meta["runtime_merged_inventory"] = result
    return result


def test_07_later_success_cannot_erase_an_existing_coverage_gap() -> None:
    previous_gap, success = z3.Bools("prior_gap next_success")
    gap = z3.Or(previous_gap, z3.Not(success))
    _prove(previous_gap, success, z3.Not(gap))
    for prior_gap, next_success in product((False, True), repeat=2):
        meta: dict[str, Any] = {}
        _inventory(meta, success=not prior_gap)
        result = _inventory(meta, success=next_success)
        _matches((previous_gap, success), gap, (prior_gap, next_success), result["parse_degraded"] is True)


def test_08_idempotence_and_worker_order_invariance() -> None:
    old, new, other = z3.Bools("prior_member incoming_member second_worker_member")
    single = z3.Or(old, new)
    _prove(z3.Or(single, new) != single)
    _prove(z3.Or(z3.Or(old, new), other) != z3.Or(z3.Or(old, other), new))

    # Compare actual normalized inventory bytes for worker batches in either order,
    # and after repeat delivery. WK01-A and test_parallel_analyzers exercise scheduling.
    a, b = ("192.0.2.17", "198.51.100.24"), ("192.0.2.17", "203.0.113.45")
    first: dict[str, Any] = {}
    serial = _inventory(first, values=(*a, *b))
    duplicate = _inventory(first, values=a)
    second: dict[str, Any] = {}
    _inventory(second, values=b)
    reordered = _inventory(second, values=a)
    assert serial["remote_endpoints"] == 3
    assert json.dumps(serial, sort_keys=True) == json.dumps(duplicate, sort_keys=True)
    assert json.dumps(serial, sort_keys=True) == json.dumps(reordered, sort_keys=True)
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)

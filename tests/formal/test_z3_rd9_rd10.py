"""Formal Z3 SMT invariant proofs for INT-1C (RD9 & RD10).

Proves exact int64 overflow freedom, structural cloud/dynamic exemptions (RD9),
and bare generic server/CDN non-positivity + weak-candidate exposure caps (RD10)
directly over the bundled verified JSON rule weights.
"""

from __future__ import annotations

from pathlib import Path

import pytest

z3 = pytest.importorskip("z3")

from fxapk.core import _rd9_algo_domain as rd9  # noqa: E402
from fxapk.core import _rd10_response_panel as rd10  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RD9_RULES_PATH = REPO_ROOT / "fxapk" / "rules" / rd9.RULES_FILENAME
RD10_RULES_PATH = REPO_ROOT / "fxapk" / "rules" / rd10.RULES_FILENAME


def _load_rd9() -> rd9.AlgoDomainScorer:
    assert RD9_RULES_PATH.is_file(), f"Missing bundled RD9 rule weights: {RD9_RULES_PATH}"
    return rd9.load_model(RD9_RULES_PATH)


def _load_rd10() -> rd10.PanelPaymentModel:
    assert RD10_RULES_PATH.is_file(), f"Missing bundled RD10 rule weights: {RD10_RULES_PATH}"
    return rd10.load_model(RD10_RULES_PATH)


def _rd9_bounded_vars() -> tuple[list[object], list[object]]:
    xs: list[object] = []
    constraints: list[object] = []
    for fname in rd9.FEATURE_NAMES:
        lo, hi = rd9.FEATURE_BOUNDS[fname]
        v = z3.Int(f"rd9_{fname}")
        xs.append(v)
        constraints.append(v >= lo)
        constraints.append(v <= hi)
    return xs, constraints


# ---------------------------------------------------------------------------
# RD9 Formal Z3 Invariants
# ---------------------------------------------------------------------------


def test_z3_rd9_int64_no_overflow() -> None:
    """Prove every product w_i * x_i and cumulative sum stays within signed int64."""
    scorer = _load_rd9()
    xs, bounds = _rd9_bounded_vars()

    # Non-vacuous check: bounded feature space is satisfiable.
    sanity = z3.Solver()
    sanity.add(*bounds)
    assert sanity.check() == z3.sat

    acc = z3.IntVal(scorer.bias_int64)
    overflow_clauses = [acc < rd9.INT64_MIN, acc > rd9.INT64_MAX]
    for w, x in zip(scorer.weights_int64, xs):
        prod = z3.IntVal(w) * x
        overflow_clauses.append(prod < rd9.INT64_MIN)
        overflow_clauses.append(prod > rd9.INT64_MAX)
        acc = acc + prod
        overflow_clauses.append(acc < rd9.INT64_MIN)
        overflow_clauses.append(acc > rd9.INT64_MAX)

    solver = z3.Solver()
    solver.add(*bounds)
    solver.add(z3.Or(*overflow_clauses))
    assert solver.check() == z3.unsat


@pytest.mark.parametrize(
    "veto_feature",
    [
        "is_managed_cloud_suffix",
        "has_ipv4_dash_quad",
        "is_punycode_xn",
        "is_service_underscore",
    ],
)
def test_z3_rd9_cloud_dynamic_and_structural_vetoes(veto_feature: str) -> None:
    """Prove each exemption feature strictly forces score < threshold_int64."""
    scorer = _load_rd9()
    xs, bounds = _rd9_bounded_vars()
    veto_idx = rd9.FEATURE_INDEX[veto_feature]

    score = z3.IntVal(scorer.bias_int64)
    for w, x in zip(scorer.weights_int64, xs):
        score = score + z3.IntVal(w) * x

    # Non-vacuous premise check: veto_feature == 1 is satisfiable under bounds.
    sanity = z3.Solver()
    sanity.add(*bounds, xs[veto_idx] == 1)
    assert sanity.check() == z3.sat

    # Prove negation (score >= threshold_int64) is UNSAT.
    solver = z3.Solver()
    solver.add(*bounds, xs[veto_idx] == 1, score >= scorer.threshold_int64)
    assert solver.check() == z3.unsat


# ---------------------------------------------------------------------------
# RD10 Formal Z3 Invariants
# ---------------------------------------------------------------------------


def test_z3_rd10_int64_no_overflow() -> None:
    """Prove all 4 class scores and benign margins stay within signed int64."""
    model = _load_rd10()
    fids = sorted(model.feature_weights.keys())
    bv = [z3.Int(f"f_{i}") for i in range(len(fids))]

    base_constraints: list[object] = []
    for v in bv:
        base_constraints.append(z3.Or(v == 0, v == 1))
    base_constraints.append(z3.Sum(bv) <= model.max_active_features)

    # Non-vacuous check
    sanity = z3.Solver()
    sanity.add(*base_constraints)
    assert sanity.check() == z3.sat

    scores = []
    for c_idx in range(4):
        terms = [
            z3.IntVal(model.feature_weights[fid][c_idx]) * bv[i]
            for i, fid in enumerate(fids)
            if model.feature_weights[fid][c_idx] != 0
        ]
        scores.append(z3.IntVal(model.bias_int64[c_idx]) + (z3.Sum(terms) if terms else 0))

    overflow_clauses = []
    for s in scores:
        overflow_clauses.append(s < rd10.INT64_MIN)
        overflow_clauses.append(s > rd10.INT64_MAX)
    for c_idx in (1, 2, 3):
        margin = scores[c_idx] - scores[0]
        overflow_clauses.append(margin < rd10.INT64_MIN)
        overflow_clauses.append(margin > rd10.INT64_MAX)

    solver = z3.Solver()
    solver.add(*base_constraints)
    solver.add(z3.Or(*overflow_clauses))
    assert solver.check() == z3.unsat


def test_z3_rd10_bare_generic_server_or_cdn_error_never_positive() -> None:
    """Prove any generic server/CDN response combination can never cross a positive gate."""
    model = _load_rd10()

    generic_headers_set = set(rd10.GENERIC_STANDARD_HEADERS)
    allowed_generic: set[str] = (
        set(rd10.GENERIC_STATUS_FEATURES)
        | set(rd10.GENERIC_SERVER_BANNERS)
        | set(rd10.GENERIC_AUX_FEATURES)
    )
    for fid in model.feature_weights:
        if fid.startswith("hseq:"):
            pair = fid[5:]
            if ">" in pair:
                left, right = pair.split(">", 1)
                if left in generic_headers_set and right in generic_headers_set:
                    allowed_generic.add(fid)

    active_generic_fids = sorted(fid for fid in allowed_generic if fid in model.feature_weights)
    assert active_generic_fids, "Expected non-empty generic feature overlap with RD10 vocabulary"

    gvars = {fid: z3.Int(f"g_{i}") for i, fid in enumerate(active_generic_fids)}
    constraints: list[object] = [z3.Or(v == 0, v == 1) for v in gvars.values()]
    constraints.append(z3.Sum(list(gvars.values())) <= model.max_active_features)

    # Exactly one status bucket active (when present in weighted vocab)
    status_vars = [gvars[fid] for fid in rd10.GENERIC_STATUS_FEATURES if fid in gvars]
    if status_vars:
        constraints.append(z3.Sum(status_vars) <= 1)

    # Non-vacuous check
    sanity = z3.Solver()
    sanity.add(*constraints)
    assert sanity.check() == z3.sat

    scores = []
    for c_idx in range(4):
        terms = [
            z3.IntVal(model.feature_weights[fid][c_idx]) * gvars[fid]
            for fid in active_generic_fids
            if model.feature_weights[fid][c_idx] != 0
        ]
        scores.append(z3.IntVal(model.bias_int64[c_idx]) + (z3.Sum(terms) if terms else 0))

    positive_triggers = []
    for c_idx, cls_name in enumerate(rd10.POSITIVE_CLASSES, start=1):
        positive_triggers.append(
            z3.And(
                scores[c_idx] >= model.class_threshold_int64[cls_name],
                scores[c_idx] - scores[0] >= model.margin_int64[cls_name],
            )
        )

    solver = z3.Solver()
    solver.add(*constraints)
    solver.add(z3.Or(*positive_triggers))
    assert solver.check() == z3.unsat


def test_z3_rd10_empty_response_always_benign_and_policy_caps_hold() -> None:
    """Prove empty response stays benign and weak-candidate exposure policy caps hold."""
    model = _load_rd10()

    # Empty response has at most status:other active
    w_other = model.feature_weights.get("status:other", (0, 0, 0, 0))
    s_empty = [z3.IntVal(model.bias_int64[i] + w_other[i]) for i in range(4)]

    empty_triggers = [
        z3.And(
            s_empty[c_idx] >= model.class_threshold_int64[cls_name],
            s_empty[c_idx] - s_empty[0] >= model.margin_int64[cls_name],
        )
        for c_idx, cls_name in enumerate(rd10.POSITIVE_CLASSES, start=1)
    ]
    solver_empty = z3.Solver()
    solver_empty.add(z3.Or(*empty_triggers))
    assert solver_empty.check() == z3.unsat

    # Weak-candidate exposure contract invariants
    tier = z3.Int("exposure_tier")
    promote = z3.Bool("can_promote_closure")
    net_reqs = z3.Int("network_requests_made")
    url_used = z3.Bool("url_path_features_used")

    premises = [
        tier == int(model.policy["exposure_max_tier"]),
        promote == bool(model.policy["can_promote_closure"]),
        net_reqs == int(model.policy["network_requests_made"]),
        url_used == bool(model.policy["url_path_features_used"]),
    ]

    # Non-vacuous check
    sanity = z3.Solver()
    sanity.add(*premises)
    assert sanity.check() == z3.sat

    # Prove violation of any weak-candidate cap is UNSAT
    solver_policy = z3.Solver()
    solver_policy.add(*premises)
    solver_policy.add(
        z3.Or(
            tier < 1,
            tier > rd10.WEAK_CANDIDATE_TIER,
            promote,
            net_reqs != 0,
            url_used,
        )
    )
    assert solver_policy.check() == z3.unsat

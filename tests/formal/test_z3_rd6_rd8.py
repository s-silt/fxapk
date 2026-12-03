"""Formal Z3 SMT invariant proofs for packaged RD6 and RD8 int64 models."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest

z3 = pytest.importorskip("z3")

from fxapk.core import _rd6_classifier as rd6  # noqa: E402
from fxapk.core import _rd8_repack as rd8  # noqa: E402


# ---------------------------------------------------------------------------
# RD6 Formal Invariants (calibrated app classifier)
# ---------------------------------------------------------------------------


def test_z3_rd6_safety_overflow_exclusivity_and_reachability() -> None:
    model = rd6.load_default_calibrated_weights()
    num_f = len(model.feature_names)
    num_c = len(model.classes)
    f_idx = {name: idx for idx, name in enumerate(model.feature_names)}

    comm_set = set(model.commercial_sdk_indices)
    host_allowed = (
        comm_set
        | set(model.benign_host_perm_indices)
        | {model.repack_suspected_idx, f_idx["is_hardened"]}
    )
    indep_idx = model.independent_c2_indices
    repack_idx = model.repack_suspected_idx

    def new_solver(*, qf_lia: bool = True) -> Any:
        s = z3.SolverFor("QF_LIA") if qf_lia else z3.Solver()
        s.set("timeout", 15_000)
        return s

    def bind_dots_and_scores(
        solver: Any, xs: list[Any], tag: str
    ) -> tuple[list[Any], list[Any]]:
        dots = [z3.Int(f"{tag}_dot_{c}") for c in range(num_c)]
        sv = [z3.Int(f"{tag}_s_{c}") for c in range(num_c)]
        for c in range(num_c):
            row = model.weights_bp[c]
            terms = [row[j] * xs[j] for j in range(num_f) if row[j] != 0]
            solver.add(dots[c] == (z3.Sum(terms) if terms else 0))
            solver.add(sv[c] == dots[c] + model.bias_bp[c])
        return dots, sv

    def sym_selects(xs: list[Any], sv: list[Any], c: int) -> Any:
        conds = [
            sv[c] - sv[0] >= model.min_benign_margin_bp[c],
            sv[c] >= model.min_score_threshold_bp[c],
        ]
        for other in range(1, num_c):
            if other != c:
                conds.append(sv[c] - sv[other] >= model.min_runner_up_margin_bp)
        guard = z3.And(xs[repack_idx] == 1, z3.And([xs[j] == 0 for j in indep_idx]))
        conds.append(z3.Not(guard))
        return z3.And(conds)

    # Theorem 1: repack_suspected without independent C2/stealer -> UNSAT on all fraud classes.
    xs1 = [z3.Int(f"r1_x_{j}") for j in range(num_f)]
    s1 = new_solver()
    s1.add([z3.And(v >= 0, v <= 1) for v in xs1])
    _, sv1 = bind_dots_and_scores(s1, xs1, "r1")
    s1.add(xs1[repack_idx] == 1)
    s1.add([xs1[j] == 0 for j in indep_idx])
    s1.add(z3.Or([sym_selects(xs1, sv1, c) for c in range(1, num_c)]))
    assert s1.check() == z3.unsat

    # Theorem 2: Ignoring explicit guard, repack + host SDKs/perms/hardening -> UNSAT on margin.
    xs2 = [z3.Int(f"r2_x_{j}") for j in range(num_f)]
    s2 = new_solver()
    s2.add([z3.And(v >= 0, v <= 1) for v in xs2])
    s2.add(xs2[repack_idx] == 1)
    s2.add([xs2[j] == 0 for j in range(num_f) if j not in host_allowed])
    _, sv2 = bind_dots_and_scores(s2, xs2, "r2")
    s2.add(z3.Or([sv2[c] - sv2[0] >= model.min_benign_margin_bp[c] for c in range(1, num_c)]))
    assert s2.check() == z3.unsat

    # Theorem 3: Commercial SDKs alone -> UNSAT on benign margin.
    xs3 = [z3.Int(f"r3_x_{j}") for j in range(num_f)]
    s3 = new_solver()
    s3.add([z3.And(v >= 0, v <= 1) for v in xs3])
    s3.add([xs3[j] == 0 for j in range(num_f) if j not in comm_set])
    _, sv3 = bind_dots_and_scores(s3, xs3, "r3")
    s3.add(z3.Or([sv3[c] - sv3[0] >= model.min_benign_margin_bp[c] for c in range(1, num_c)]))
    assert s3.check() == z3.unsat

    # Theorem 4: Complete int64 non-overflow across dots, scores, and all pairwise margins.
    for c in range(num_c):
        assert sum(abs(w) for w in model.weights_bp[c]) + abs(model.bias_bp[c]) <= rd6.MAX_SAFE_SCORE_ABS
    xs4 = [z3.Int(f"r4_x_{j}") for j in range(num_f)]
    s4 = new_solver()
    s4.add([z3.And(v >= 0, v <= 1) for v in xs4])
    dots4, sv4 = bind_dots_and_scores(s4, xs4, "r4")
    for c in range(num_c):
        assert s4.check([dots4[c] < rd6.INT64_MIN]) == z3.unsat
        assert s4.check([dots4[c] > rd6.INT64_MAX]) == z3.unsat
        assert s4.check([sv4[c] < rd6.INT64_MIN]) == z3.unsat
        assert s4.check([sv4[c] > rd6.INT64_MAX]) == z3.unsat
    for c in range(1, num_c):
        assert s4.check([sv4[c] - sv4[0] < rd6.INT64_MIN]) == z3.unsat
        assert s4.check([sv4[c] - sv4[0] > rd6.INT64_MAX]) == z3.unsat
        for other in range(1, num_c):
            if other != c:
                assert s4.check([sv4[c] - sv4[other] < rd6.INT64_MIN]) == z3.unsat
                assert s4.check([sv4[c] - sv4[other] > rd6.INT64_MAX]) == z3.unsat

    # Theorem 5: Mutual exclusivity over arbitrary integer scores.
    xs5 = [z3.Int(f"r5_x_{j}") for j in range(num_f)]
    sv5 = [z3.Int(f"r5_s_{c}") for c in range(num_c)]
    s5 = new_solver()
    s5.add([z3.And(v >= 0, v <= 1) for v in xs5])
    sel5 = [sym_selects(xs5, sv5, c) for c in range(1, num_c)]
    s5.add(
        z3.Or(
            [z3.And(sel5[i], sel5[j]) for i in range(len(sel5)) for j in range(i + 1, len(sel5))]
        )
    )
    assert s5.check() == z3.unsat

    # Non-vacuity: every one of the 9 fraud classes is reachable and agrees with runtime;
    # all-zero vector strictly abstains.
    s_reach = new_solver(qf_lia=False)
    xb = [z3.Bool(f"rb_{j}") for j in range(num_f)]
    sv_r = [z3.Int(f"rs_{c}") for c in range(num_c)]
    for c in range(num_c):
        row = model.weights_bp[c]
        s_reach.add(
            sv_r[c]
            == z3.Sum([model.bias_bp[c]] + [z3.If(xb[j], row[j], 0) for j in range(num_f) if row[j] != 0])
        )
    guard_r = z3.And(xb[repack_idx], z3.And([z3.Not(xb[j]) for j in indep_idx]))
    for c in range(1, num_c):
        conds = [
            sv_r[c] - sv_r[0] >= model.min_benign_margin_bp[c],
            sv_r[c] >= model.min_score_threshold_bp[c],
            z3.Not(guard_r),
        ] + [
            sv_r[c] - sv_r[other] >= model.min_runner_up_margin_bp
            for other in range(1, num_c)
            if other != c
        ]
        assert s_reach.check(conds) == z3.sat, f"fraud class {model.classes[c]} unreachable"
        m = s_reach.model()
        w_vec = [1 if z3.is_true(m.eval(xb[j], model_completion=True)) else 0 for j in range(num_f)]
        py_res = rd6.classify_feature_vector(w_vec, model)
        assert py_res.type == model.classes[c]
        assert py_res.produce_investigation_lead is True

    py_zero = rd6.classify_feature_vector([0] * num_f, model)
    assert py_zero.type == rd6.UNDETERMINED_CLASS
    assert py_zero.produce_investigation_lead is False
    assert py_zero.all_scores_bp is None


# ---------------------------------------------------------------------------
# RD8 Formal Invariants (three-state repack isolation & prefix LUT bounds)
# ---------------------------------------------------------------------------


def test_z3_rd8_three_state_safety_overflow_and_reachability() -> None:
    policy = rd8.load_default_policy()
    specs = rd8.FEATURE_SPECS
    dim = len(specs)

    def make_solver() -> tuple[Any, list[Any], Any, Any, Any, Any, Any]:
        s = z3.SolverFor("QF_LIA")
        s.set("timeout", 15_000)
        xs = [z3.Int(f"x_{i}") for i in range(dim)]
        for i, (_, lo, hi) in enumerate(specs):
            s.add(xs[i] >= lo, xs[i] <= hi)

        def dot(weights: Sequence[int], bias: int) -> Any:
            terms = [w * xs[i] for i, w in enumerate(weights) if w != 0]
            return z3.Sum([bias, *terms])

        sr, ss, su = z3.Ints("score_repack score_self score_unk")
        s.add(sr == dot(policy.weights_repack_bp, policy.bias_repack_bp))
        s.add(ss == dot(policy.weights_self_built_bp, policy.bias_self_built_bp))
        s.add(su == dot(policy.weights_unknown_bp, policy.bias_unknown_bp))

        repack_non_dex = z3.Or(
            xs[8] == 1,
            z3.And(xs[27] == 1, xs[9] >= policy.rich_stack_min_families),
        )
        repack_vis_dex = z3.And(
            xs[16] == 0,
            xs[21] >= 1,
            z3.Or(xs[23] >= 1, xs[24] >= 1, xs[21] >= 2),
        )
        is_repack = z3.And(
            sr - ss >= policy.min_repack_margin_bp,
            sr - su >= policy.min_repack_margin_bp,
            sr >= policy.min_repack_score_bp,
            z3.Or(repack_non_dex, repack_vis_dex),
        )
        is_self = z3.And(
            ss - sr >= policy.min_self_built_margin_bp,
            ss - su >= policy.min_self_built_margin_bp,
            ss >= policy.min_self_built_score_bp,
            xs[1] == 1,
            xs[15] == 0,
            xs[16] == 0,
            xs[29] == 0,
            xs[5] == 0,
            xs[26] == 0,
            xs[9] <= policy.thin_stack_max_families,
            xs[0] == 0,
            xs[8] == 0,
        )
        return s, xs, sr, ss, su, is_repack, is_self

    # Theorem 1: Three-state mutual exclusivity (is_repack AND is_self is UNSAT).
    s1, _, _, _, _, is_repack1, is_self1 = make_solver()
    assert s1.check([is_repack1, is_self1]) == z3.unsat

    # Theorem 2: Hardened or DEX-blind -> zero self_built.
    s2, xs2, _, _, _, _, is_self2 = make_solver()
    assert s2.check([z3.Or(xs2[15] == 1, xs2[16] == 1), is_self2]) == z3.unsat

    # Theorem 3: Debug certificate -> zero self_built.
    s3, xs3, _, _, _, _, is_self3 = make_solver()
    assert s3.check([xs3[5] == 1, is_self3]) == z3.unsat

    # Theorem 4: Incomplete evidence or partial DEX -> zero self_built.
    s4, xs4, _, _, _, _, is_self4 = make_solver()
    assert s4.check([z3.Or(xs4[26] == 1, xs4[29] == 1), is_self4]) == z3.unsat

    # Theorem 5: Blind DEX repack requires non-DEX corroboration (twin OR non-dict random + rich stack).
    s5, xs5, _, _, _, is_repack5, _ = make_solver()
    no_non_dex_proof = z3.And(
        xs5[8] == 0,
        z3.Not(z3.And(xs5[27] == 1, xs5[9] >= policy.rich_stack_min_families)),
    )
    assert s5.check([xs5[16] == 1, no_non_dex_proof, is_repack5]) == z3.unsat

    # Theorem 6: Complete int64 non-overflow across verdict scores & pairwise margins.
    s6, _, sr6, ss6, su6, _, _ = make_solver()
    for expr in (sr6, ss6, su6, sr6 - ss6, sr6 - su6, ss6 - sr6, ss6 - su6):
        assert s6.check([expr < rd8.INT64_MIN]) == z3.unsat
        assert s6.check([expr > rd8.INT64_MAX]) == z3.unsat

    # Prefix scorer linear int64 non-overflow.
    cfg = policy.prefix_scorer
    sp = z3.SolverFor("QF_LIA")
    px = [z3.Int(f"px_{i}") for i in range(len(rd8.PREFIX_FEATURE_SPECS))]
    for i, (_, lo, hi) in enumerate(rd8.PREFIX_FEATURE_SPECS):
        sp.add(px[i] >= lo, px[i] <= hi)
    raw_bp = z3.Sum([cfg.bias_bp, *[w * px[i] for i, w in enumerate(cfg.weights_bp) if w != 0]])
    assert sp.check([raw_bp < rd8.INT64_MIN]) == z3.unsat
    assert sp.check([raw_bp > rd8.INT64_MAX]) == z3.unsat

    # Non-vacuity: all 3 verdicts reachable and agree with runtime decide_three_state_from_vector.
    sw, xsw, _, _, _, is_repack_w, is_self_w = make_solver()
    for expected_verdict, cond in (
        (rd8.VERDICT_REPACK_SUSPECTED, is_repack_w),
        (rd8.VERDICT_SELF_BUILT, is_self_w),
        (rd8.VERDICT_UNKNOWN, z3.And(z3.Not(is_repack_w), z3.Not(is_self_w))),
    ):
        assert sw.check([cond]) == z3.sat, f"verdict {expected_verdict} unreachable"
        m = sw.model()
        vec = tuple(m.eval(xsw[i], model_completion=True).as_long() for i in range(dim))
        py_verdict, _ = rd8.decide_three_state_from_vector(vec, policy)
        assert py_verdict == expected_verdict

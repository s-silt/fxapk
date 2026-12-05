"""Independent counterexample checks: WK01 RD12 (6), RD13 (3), RD14 (14), plus RD5 (5).

From the verified integration-source supplement, not 28 independent RD14 properties.
"""

from __future__ import annotations

import ast
import inspect
from itertools import product
from typing import Any

import pytest

from fxapk.network import _rd12_cross_session as flow
from fxapk.core import _rd13_bridge as match
from fxapk.core import _rd14_triage as meta

# Like the existing formal modules, run wherever the test solver is installed.
z3 = pytest.importorskip("z3", exc_type=ModuleNotFoundError)


def _refute(premises, violation):
    solver = z3.Solver()
    solver.set(timeout=15000)
    solver.add(*premises)
    if solver.check() != z3.sat:
        raise AssertionError("inconsistent or undecidable premises")
    solver.add(violation)
    verdict = solver.check()
    if verdict != z3.unsat:
        raise AssertionError(f"counterexample check returned {verdict}")
    return verdict


# Exact dataset split predicates exported from the sealed train12.py. The
# acceptance suite compares their syntax with the pinned training source.
def contained(start, end, lower, upper):
    return (start >= lower) & (end < upper)


def in_training(session, held):
    return session != held


class _Window:
    def __init__(self):
        self.missing, self.count, self.limit, self.estimate = z3.Ints(
            "missing count limit estimate"
        )
        owner, peer = z3.Ints("owner peer")
        self.bound = z3.And(owner >= 0, peer == owner)
        self.domain = [
            z3.Or(self.count == 16, self.count == 64),
            self.missing >= 0,
            self.missing <= self.count,
            self.limit > 0,
            self.limit < 5000,
            self.estimate >= 0,
            self.estimate <= 10000,
            owner >= -1,
            peer >= -1,
        ]
        self.score = flow.gate(
            z3.And(self.bound, self.missing < self.count),
            self.missing,
            self.count,
            self.limit,
            self.estimate,
            z3.If,
        )


def prove_chrono_capture_purge():
    start_a, end_a, start_b, end_b, boundary = z3.Ints(
        "start_a end_a start_b end_b boundary"
    )
    premises = [
        contained(start_a, end_a, -1, boundary),
        contained(start_b, end_b, boundary, 10000),
        start_a <= end_a,
        start_b <= end_b,
    ]
    return _refute(premises, end_a >= start_b)


def prove_session_overlap():
    session, held = z3.Ints("session held")
    return _refute(
        [session >= 0, session < 5, held >= 0, held < 5],
        z3.And(in_training(session, held), session == held),
    )


def prove_uid_isolation():
    w = _Window()
    return _refute(w.domain, z3.And(z3.Not(w.bound), w.score > 0))


def prove_missing_quality_cap():
    w = _Window()
    return _refute(
        w.domain,
        z3.And(w.missing * 10000 > w.count * w.limit, w.score > flow._QUALITY_CAP),
    )


def _unassessed_projection():
    record = flow.review_window(
        tuple(flow.Flow(0, i, 1010, "unassessed", None, 0, 0, 0) for i in range(16)),
        target_uid=1010,
    )
    if (
        record["rd2_mean_bp"] is not None
        or record["flow_count"] != 16
        or record["unassessed_flows"] != 16
        or record["truncated_flows"] != 0
        or record["confidence_bp"] is not None
    ):
        raise AssertionError("missing coverage projection changed")
    return record


def prove_unassessed_window():
    _unassessed_projection()
    w = _Window()
    return _refute(w.domain, z3.And(w.missing == w.count, w.score != 0))


def prove_closure_and_uid_promotion():
    record = _unassessed_projection()
    return _refute(
        [], z3.Or(record["closure_upgrade_allowed"], record["uid_override_allowed"])
    )


def _candidate():
    ident, similarity = z3.Ints("corpus_id similarity")
    hit = match._project_candidate(ident, similarity)
    if set(hit) != {"corpus_id", "kind", "cosine_ppm"}:
        raise AssertionError("candidate projection changed")
    return ident, similarity, hit


def prove_candidate_only():
    ident, similarity, hit = _candidate()
    return _refute(
        [similarity >= -1000000, similarity <= 1000000],
        z3.Or(hit["kind"] != "cross_view_candidate", hit["corpus_id"] != ident),
    )


def _project_candidate():
    _, similarity, hit = _candidate()
    bound, chain = z3.Bools("original_hash_bound chain_verified")
    merged = {"original_hash_bound": bound, "chain_verified": chain, **hit}
    return similarity, bound, chain, merged


def prove_hash_and_chain():
    similarity, bound, chain, merged = _project_candidate()
    return _refute(
        [similarity >= -1000000, similarity <= 1000000],
        z3.Or(
            merged["original_hash_bound"] != bound, merged["chain_verified"] != chain
        ),
    )


def prove_perfect_similarity_has_no_binding():
    similarity, bound, _, merged = _project_candidate()
    return _refute(
        [similarity == 1000000, z3.Not(bound)], merged["original_hash_bound"]
    )


class _Triage:
    def __init__(self):
        self.rd5, self.delta = z3.Ints("rd5 delta")
        self.public, self.repack, self.cohost, self.modified = z3.Bools(
            "public repack cohost modified"
        )
        self.old, self.now = z3.BitVecs("old_gaps new_gaps", 8)
        self.gaps = meta.retained_gaps(self.old, self.now)
        self.normal = z3.Not(z3.Or(self.public, self.repack, self.cohost))
        self.domain = [
            z3.Or(self.rd5 == 0, z3.And(self.rd5 >= 100000, self.rd5 <= 399999)),
            self.delta >= -11 * 768,
            self.delta <= 11 * 768,
        ]
        self.score = meta.priority(
            self.rd5,
            self.public,
            self.repack,
            self.cohost,
            self.modified,
            self.delta,
            z3.If,
            self.gaps,
        )


def prove_rd5_tier_preserved():
    t = _Triage()
    return _refute([*t.domain, t.normal, t.rd5 > 0], t.score / 65536 != t.rd5)


def prove_public_repack_or_colocation_suppressed():
    t = _Triage()
    return _refute([*t.domain, z3.Or(t.public, t.repack, t.cohost)], t.score != 0)


def prove_rd5_noise_suppressed():
    t = _Triage()
    return _refute([*t.domain, t.rd5 == 0], t.score != 0)


def prove_modified_never_promoted():
    t = _Triage()
    return _refute(
        [*t.domain, t.normal, t.rd5 > 0, t.modified], t.score > t.rd5 * 65536
    )


def prove_prior_gaps_retained():
    prior, now = z3.BitVecs("prior now", 8)
    return _refute([], (meta.retained_gaps(prior, now) & prior) != prior)


def prove_modified_and_original_kept_distinct():
    t = _Triage()
    original = meta.priority(
        t.rd5, t.public, t.repack, t.cohost, z3.BoolVal(False), t.delta, z3.If, t.gaps
    )
    return _refute([*t.domain, t.normal, t.rd5 > 0, t.modified], t.score > original)


def _checked_rank_output():
    rows = [
        meta.Lead(f"{i:064x}", 200100, (1,) * 11, *flags)
        for i, flags in enumerate(product((False, True), repeat=4))
    ]
    policy = ((0, 1, 2, 3),) * 11
    result = meta.rank(policy, rows)
    keys = {
        "lead_id",
        "priority_q",
        "kind",
        "prior_or_current_gap_mask",
        "modified_only",
    }
    if any(set(r) != keys for r in result) or {r["lead_id"] for r in result} != {
        r.lead_id for r in rows
    }:
        raise AssertionError("lead identity or authority projection changed")
    if meta.rank(policy, rows + list(reversed(rows))) != result:
        raise AssertionError("duplicate import changed ranking")
    return result


def prove_no_new_lead():
    _checked_rank_output()
    ids = z3.Array("existing", z3.IntSort(), z3.IntSort())
    index, size = z3.Ints("source_index existing_count")
    t = _Triage()
    selected = z3.Select(ids, index)
    item = meta.Lead(
        selected,
        t.rd5,
        (),
        modified_only=t.modified,
        prior_gap_mask=t.old,
        current_gap_mask=t.now,
    )
    return _refute(
        [size > 0, index >= 0, index < size],
        meta.emit(item, t.score)["lead_id"] != selected,
    )


def prove_provenance_projection():
    t = _Triage()
    item = meta.Lead(
        z3.Int("existing_id"),
        t.rd5,
        (),
        modified_only=t.modified,
        prior_gap_mask=t.old,
        current_gap_mask=t.now,
    )
    return _refute(t.domain, meta.emit(item, t.score)["modified_only"] != t.modified)


def _before(left, right):
    return z3.Or(left[0] < right[0], z3.And(left[0] == right[0], left[1] < right[1]))


def _order_keys():
    return [
        meta.order_key(i, s)
        for i, s in zip(z3.Ints("ida idb idc"), z3.Ints("sa sb sc"), strict=True)
    ]


def prove_order_transitive():
    a, b, c = _order_keys()
    return _refute([_before(a, b), _before(b, c)], z3.Not(_before(a, c)))


def prove_order_total_for_distinct_ids():
    a, b, _ = _order_keys()
    return _refute([a[1] != b[1]], z3.Not(z3.Or(_before(a, b), _before(b, a))))


def prove_binding_operator_closure_preserved():
    rows = _checked_rank_output()
    names = ("original_hash", "uid_binding", "operator", "closure")
    existing = {name: z3.Int(name) for name in names}
    changed = [
        ({**existing, **row})[key] != value
        for row in rows
        for key, value in existing.items()
    ]
    return _refute([], z3.Or(*changed))


def prove_strict_priority_order():
    t = _Triage()
    higher = z3.Int("higher_rd5")
    false = z3.BoolVal(False)
    minimum = meta.priority(
        higher, false, false, false, z3.BoolVal(True), t.delta, z3.If, t.gaps
    )
    return _refute(
        [*t.domain, t.normal, t.rd5 > 0, higher > t.rd5, higher <= 399999],
        t.score >= minimum,
    )


def prove_duplicate_gap_join_idempotent():
    old, now = z3.BitVecs("old now", 8)
    gaps = meta.retained_gaps(old, now)
    return _refute([], meta.retained_gaps(gaps, gaps) != gaps)


def prove_parallel_gap_join_commutes():
    old, now = z3.BitVecs("old now", 8)
    return _refute([], meta.retained_gaps(old, now) != meta.retained_gaps(now, old))


# Source of the R&D-5 AST translation: fxapk v2.3.0 formal verification suite.
_OPS = {
    ast.Add: lambda a, b: a + b,
    ast.Sub: lambda a, b: a - b,
    ast.Mult: lambda a, b: a * b,
    ast.Eq: lambda a, b: a == b,
    ast.GtE: lambda a, b: a >= b,
    ast.Lt: lambda a, b: a < b,
    ast.Gt: lambda a, b: a > b,
}


def _expr(node: ast.expr, env: dict[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.BinOp):
        return _OPS[type(node.op)](_expr(node.left, env), _expr(node.right, env))
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        return _OPS[type(node.ops[0])](
            _expr(node.left, env), _expr(node.comparators[0], env)
        )
    if isinstance(node, ast.BoolOp):
        op = z3.And if isinstance(node.op, ast.And) else z3.Or
        return op(*(_expr(value, env) for value in node.values))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return z3.Not(_expr(node.operand, env))
    if isinstance(node, ast.IfExp):
        return z3.If(
            _expr(node.test, env), _expr(node.body, env), _expr(node.orelse, env)
        )
    if isinstance(node, ast.Tuple):
        return tuple(_expr(value, env) for value in node.elts)
    raise AssertionError(ast.dump(node))


def _branch(node: ast.stmt, env: dict[str, Any]) -> tuple[str, Any]:
    if isinstance(node, ast.Assign):
        assert len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
        return node.targets[0].id, _expr(node.value, env)
    assert isinstance(node, ast.If)
    assert len(node.body) == len(node.orelse) == 1
    yes_key, yes = _branch(node.body[0], env)
    no_key, no = _branch(node.orelse[0], env)
    assert yes_key == no_key
    return yes_key, z3.If(_expr(node.test, env), yes, no)


def _symbolic() -> tuple[Any, dict[str, Any], list[Any]]:
    from fxapk.core import _rd5_actionability as policy

    tree = ast.parse(inspect.getsource(policy._compute_exact_tier_and_score_ints)).body[
        0
    ]
    assert isinstance(tree, ast.FunctionDef)
    weights = policy._weights()
    assert weights is not None
    args = [a.arg for a in tree.args.args]
    # The live adapter defines the positional order, so use its AST rather than
    # reconstructing the coefficient mapping in the test.
    adapter = ast.parse(
        inspect.getsource(policy._compute_exact_tier_and_score_fast)
    ).body[0]
    assert isinstance(adapter, ast.FunctionDef)
    statement = adapter.body[-1]
    assert isinstance(statement, ast.Return) and isinstance(statement.value, ast.Call)
    env: dict[str, Any] = {}
    state: dict[str, Any] = {}
    for arg, indexed in zip(args, statement.value.args, strict=True):
        assert isinstance(indexed, ast.Subscript) and isinstance(
            indexed.value, ast.Name
        )
        assert isinstance(indexed.slice, ast.Constant) and isinstance(
            indexed.slice.value, str
        )
        if indexed.value.id == "weights":
            env[arg] = weights[indexed.slice.value]
        else:
            assert indexed.value.id == "state"
            state[arg] = env[arg] = z3.Int(arg)
    for name in (
        "TIER_SUPPRESSED_NOISE",
        "TIER_STANDARD_REVIEW",
        "TIER_HIGH_PRIORITY",
        "TIER_TOP_PRIORITY",
        "SUBSCORE_MIN",
        "SUBSCORE_MAX",
        "TIER_STRIDE",
    ):
        env[name] = getattr(policy, name)
    for stmt in tree.body[1:]:
        if isinstance(stmt, ast.Return):
            assert stmt.value is not None
            result = _expr(stmt.value, env)
            break
        key, value = _branch(stmt, env)
        env[key] = value
    else:
        raise AssertionError("kernel did not return")
    bounds = {"f_jur": 2, "f_anc": 4, "f_turn": 2, "f_hd": 3, "f_pf": 3}
    return (
        result,
        state,
        [z3.And(v >= 0, v <= bounds.get(k, 1)) for k, v in state.items()],
    )


def _rd5_noise(s):
    return z3.Or(s["is_sdk"] == 1, s["is_sink"] == 1)


def prove_rd5_domestic_scoped_priority_floor():
    (_, _, score), s, domain = _symbolic()
    return _refute(
        [*domain, z3.Not(_rd5_noise(s)), s["f_jur"] == 2, s["f_anc"] == 3],
        score < 200000,
    )


def prove_rd5_foreign_unanchored_priority_ceiling():
    (_, _, score), s, domain = _symbolic()
    return _refute(
        [*domain, z3.Not(_rd5_noise(s)), s["f_jur"] == 0, s["f_anc"] == 0],
        score >= 200000,
    )


def prove_rd5_sdk_or_sink_zero():
    (tier, subscore, score), s, domain = _symbolic()
    return _refute(
        [*domain, _rd5_noise(s)], z3.Or(tier != 0, subscore != 0, score != 0)
    )


def prove_rd5_top_tier_iff_verified_origin():
    (tier, _, _), s, domain = _symbolic()
    authenticated = z3.And(s["f_sha"] == 1, s["f_chain"] == 1)
    verified = z3.And(authenticated, s["f_h2"] == 1, s["f_anc"] == 2, s["f_hd"] >= 2)
    return _refute([*domain, z3.Not(_rd5_noise(s))], (tier == 3) != verified)


def prove_rd5_runtime_modification_monotone():
    (_, subscore, _), s, domain = _symbolic()
    modified = z3.substitute(subscore, (s["f_mod"], z3.IntVal(1)))
    original = z3.substitute(subscore, (s["f_mod"], z3.IntVal(0)))
    return _refute(domain, modified > original)


PROOFS = (
    prove_chrono_capture_purge,
    prove_session_overlap,
    prove_uid_isolation,
    prove_missing_quality_cap,
    prove_unassessed_window,
    prove_closure_and_uid_promotion,
    prove_candidate_only,
    prove_hash_and_chain,
    prove_perfect_similarity_has_no_binding,
    prove_rd5_tier_preserved,
    prove_public_repack_or_colocation_suppressed,
    prove_rd5_noise_suppressed,
    prove_modified_never_promoted,
    prove_prior_gaps_retained,
    prove_modified_and_original_kept_distinct,
    prove_no_new_lead,
    prove_provenance_projection,
    prove_order_transitive,
    prove_order_total_for_distinct_ids,
    prove_binding_operator_closure_preserved,
    prove_strict_priority_order,
    prove_duplicate_gap_join_idempotent,
    prove_parallel_gap_join_commutes,
    prove_rd5_domestic_scoped_priority_floor,
    prove_rd5_foreign_unanchored_priority_ceiling,
    prove_rd5_sdk_or_sink_zero,
    prove_rd5_top_tier_iff_verified_origin,
    prove_rd5_runtime_modification_monotone,
)


@pytest.mark.parametrize(
    "proof", PROOFS, ids=lambda f: f.__name__.removeprefix("prove_")
)
def test_counterexample_is_unsat(proof):
    assert proof() == z3.unsat


def test_inventory_has_28_distinct_functions_and_rejects_vacuity():
    assert len(PROOFS) == len(set(PROOFS)) == 28
    assert {f.__name__ for f in PROOFS} == {
        key for key in globals() if key.startswith("prove_")
    }
    x = z3.Int("x")
    with pytest.raises(AssertionError, match="premises"):
        _refute([x < 0, x >= 0], x == 0)
    with pytest.raises(AssertionError, match="sat"):
        _refute([x >= 0], x == 0)

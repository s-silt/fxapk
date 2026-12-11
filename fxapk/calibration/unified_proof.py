"""Four Z3 obligations for the v2 scorer, not claims about extraction or runtime.

The independent-receipt and sparse profiles are explicit inputs from the
feature adapter; approval of those semantic designations is outside Z3.
SAT witnesses for predictions are replayed through the production scorer.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path
from typing import Any

from .artifact import available_feature_ids, load_calibrated_weights, score_head


@dataclass(frozen=True)
class Obligation:
    name: str
    status: str  # UNSAT, SAT, counterexample, unreachable, unknown, mismatch
    witness_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class UnifiedCertificate:
    model_sha256: str
    policy_sha256: str
    solver_version: str | None
    obligations: tuple[Obligation, ...]

    @property
    def passed(self) -> bool:
        return (
            self.solver_version is not None
            and bool(self.obligations)
            and all(item.status in {"SAT", "UNSAT"} for item in self.obligations)
        )

    def __bool__(self) -> bool:
        return self.passed


def certify_unified(
    source: bytes | Path,
    *,
    receipt_feature_ids: Sequence[int],
    sparse_allowed_ids: Sequence[int],
    sparse_required_ids: Sequence[int],
    exclusive_groups: Sequence[Sequence[int]] = (),
    timeout_ms: int = 3_000,
) -> UnifiedCertificate:
    """Certify all risk classes; there is no switch to omit an unreachable class.

    Receipt IDs identify independent high-specificity evidence. With these
    bits absent, even *multiple* weaker planes must not admit a primary
    class. In a sparse witness, the required support must be on, other allowed
    bits may vary, and all unlisted bits must be off. Require an actual review
    gain: a sparse review SAT witness also must abstain at primary.
    """
    # Re-load the sealed wire artifact inside this boundary. A copied dataclass
    # can retain the digest of a different model without being byte-identical.
    if not isinstance(source, (bytes, Path)):
        raise ValueError("proof requires sealed artifact bytes or a path")
    model = load_calibrated_weights(source)
    specs = model.feature_specs
    n = len(specs)
    available = set(available_feature_ids(model))

    def ids(items: Sequence[int], minimum: int) -> tuple[int, ...]:
        if (
            isinstance(items, (bytes, str))
            or len(items) < minimum
            or any(type(i) is not int or i < 0 or i >= n for i in items)
            or len(set(items)) != len(items)
        ):
            raise ValueError("invalid feature IDs in proof policy")
        return tuple(sorted(items))

    receipts = ids(receipt_feature_ids, 1)
    if any(specs[i].monotone_sign != 1 or specs[i].plane_bit == 0 for i in receipts):
        raise ValueError("receipt IDs must denote positive, plane-bearing features")
    sparse = ids(sparse_allowed_ids, 1)
    required = ids(sparse_required_ids, 1)
    if not set(required) <= set(sparse) or not set(required) <= available:
        raise ValueError("invalid sparse required support for this surface")
    if set(sparse) & set(receipts):
        raise ValueError("sparse review-only profile cannot contain strong receipts")
    mutex = tuple(sorted(ids(group, 2) for group in exclusive_groups))
    if type(timeout_ms) is not int or not 1 <= timeout_ms <= 120_000:
        raise ValueError("invalid timeout")
    digest = model.artifact_sha256
    policy = hashlib.sha256(
        json.dumps(
            ["unified-proof.v1", digest, receipts, sparse, required, mutex], separators=(",", ":")
        ).encode("ascii")
    ).hexdigest()
    try:
        z = import_module("z3")
        version = z.get_version_string()
    except Exception:  # The optional Z3 binding can also fail to load its native runtime.
        return UnifiedCertificate(digest, policy, None, (Obligation("solver", "unavailable"),))

    x = tuple(z.Bool(f"b{i}") for i in range(n))
    solver = z.Solver()
    solver.set(timeout=timeout_ms)
    notes: list[Obligation] = []

    def check(name: str, expr: Any, *, want_sat: bool) -> Obligation:
        solver.push()
        try:
            solver.add(expr)
            result = solver.check()
            if result == z.unknown:
                return Obligation(name, "unknown")
            if result == z.unsat:
                return Obligation(name, "unreachable" if want_sat else "UNSAT")
            assignment = solver.model()
            active = tuple(
                i for i, b in enumerate(x) if z.is_true(assignment.eval(b, model_completion=True))
            )
            return Obligation(name, "SAT" if want_sat else "counterexample", active)
        finally:
            solver.pop()

    def indicator(expr: Any, key: str) -> Any:
        # The 0..1 interval is a consequence of the equality, not a model
        # prior. Stating it explicitly gives LIA a cheap overflow proof even
        # with hundreds of interaction terms.
        bit = z.Int(key)
        solver.add(bit == z.If(expr, 1, 0), bit >= 0, bit <= 1)
        return bit

    first = [indicator(b, f"i_{i}") for i, b in enumerate(x)]
    pairs = sorted({(t.i, t.j) for h in (model.primary, model.review) for t in h.interactions_bp})
    second = {(i, j): indicator(z.And(x[i], x[j]), f"i_{i}_{j}") for i, j in pairs}
    masks = [z.Or(*(x[s.id] for s in specs if s.plane_bit == plane)) for plane in (1, 2, 4, 8)]
    count = z.Sum([z.If(bit, 1, 0) for bit in masks])
    hits: dict[str, list[Any]] = {}
    overflows: list[Any] = []
    imin, imax = -(1 << 63), (1 << 63) - 1
    for key, h in (("primary", model.primary), ("review", model.review)):
        scores = []
        for c, b in enumerate(h.bias_bp):
            terms = [first[i] * w for i, w in enumerate(h.weights_bp[c]) if w]
            terms += [second[t.i, t.j] * t.delta_bp[c] for t in h.interactions_bp if t.delta_bp[c]]
            scores.append(z.IntVal(b) + z.Sum(terms))
        for i, a in enumerate(scores):
            overflows.extend((a < imin, a > imax))
            for other in scores[:i]:
                diff = a - other
                # Check both operand orders: INT64_MIN is representable but
                # its negation is not.
                overflows.extend((diff < -imax, diff > imax))
        guard = z.BoolVal(True)
        if h.repack_guard_enabled:
            if h.repack_suspected_feature_id is None:
                raise ValueError("enabled guard lacks its trigger")
            guard = z.Or(
                z.Not(x[h.repack_suspected_feature_id]), *(x[k] for k in h.guard_unlock_feature_ids)
            )
        wins = []
        for c in range(1, len(scores)):
            rivals = [i for i in range(1, len(scores)) if i != c]
            # Earlier class wins ties. Runner-up excludes benign unless
            # benign is the only rival (one risk class).
            order = [scores[c] > scores[i] if i < c else scores[c] >= scores[i] for i in rivals]
            margins = [scores[c] - scores[i] >= h.min_runner_up_margin_bp for i in (rivals or [0])]
            wins.append(
                z.And(
                    count >= h.required_distinct_planes,
                    guard,
                    *order,
                    *margins,
                    scores[c] >= h.min_score_threshold_bp[c],
                    scores[c] - scores[0] >= h.min_benign_margin_bp[c],
                )
            )
        hits[key] = wins

    notes.append(check("T1.int64_scores_and_differences", z.Or(*overflows), want_sat=False))
    # T1 covers the entire Boolean cube. Input legality applies only to
    # classification and reachability claims below.
    solver.add(*(z.Not(x[i]) for i in range(n) if i not in available))
    for group in mutex:
        solver.add(z.PbLe([(x[i], 1) for i in group], 1))
    primary = z.Or(*hits["primary"])
    review = z.Or(*hits["review"])
    notes.append(
        check(
            "T2.insufficient_planes",
            z.And(count < model.primary.required_distinct_planes, primary),
            want_sat=False,
        )
    )
    no_receipt = z.And(*(z.Not(x[i]) for i in receipts))
    notes.append(
        check("T3.benign_no_independent_receipt", z.And(no_receipt, primary), want_sat=False)
    )
    notes.append(check("T3.any_single_plane", z.And(count <= 1, primary), want_sat=False))
    for i, hit in enumerate(hits["primary"], start=1):
        result = check(f"T4.primary.{i}", hit, want_sat=True)
        if (
            result.status == "SAT"
            and score_head(model, "primary", result.witness_ids).type != model.classes[i]
        ):
            result = Obligation(result.name, "mismatch", result.witness_ids)
        notes.append(result)
    sparse_profile = z.And(
        *(x[i] for i in required), *(z.Not(x[i]) for i in range(n) if i not in sparse)
    )
    result = check(
        "T4.sparse_review_only", z.And(sparse_profile, review, z.Not(primary)), want_sat=True
    )
    if result.status == "SAT" and (
        score_head(model, "review", result.witness_ids).type not in model.classes[1:]
        or score_head(model, "primary", result.witness_ids).type != model.undetermined_class
    ):
        result = Obligation(result.name, "mismatch", result.witness_ids)
    notes.append(result)
    return UnifiedCertificate(digest, policy, version, tuple(notes))

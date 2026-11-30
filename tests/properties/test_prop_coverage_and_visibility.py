"""Property tests: coverage lattice algebra + visibility exhaustive-claim blocking.

Lattice invariants verified with Hypothesis:
  * worst-gap monotonicity: joined rank is never lower than the max rank observed,
    and a confirmed gap can never be erased by a later benign observation;
  * rank lattice commutativity (ties aside) and idempotence;
  * gap_rank: unknown/malformed statuses carry rank 0.

Visibility invariants:
  * every claim is exhaustive/negative: whenever any required source is insufficient
    or unassessed, the claim must be blocked — "not seen" can never read as "absent";
  * positive observations never unblock anything they shouldn't.
"""

from __future__ import annotations

import pytest

st = pytest.importorskip("hypothesis.strategies")
given = pytest.importorskip("hypothesis").given

from fxapk.core import visibility as vis  # noqa: E402
from fxapk.core.coverage_lattice import (  # noqa: E402
    INPUT_GAP_RANK,
    STEP_GAP_RANK,
    VISIBILITY_GAP_RANK,
    StageReceipt,
    gap_rank,
    join,
    join_receipts,
    receipt_rank,
)


_STATUSES = st.sampled_from(sorted(VISIBILITY_GAP_RANK) + ["unknown", "nonsense", ""])
_STEP_STATUSES = st.sampled_from(sorted(STEP_GAP_RANK) + ["unknown", "weird", ""])


def _entry(status: object, marker: object = None) -> dict:
    return {"status": status, "reason": marker}


@st.composite
def entries(draw: st.DrawFn) -> object:
    """Random raw entry pool: mappings with random statuses, malformed entries mixed in."""
    kind = draw(st.integers(0, 4))
    if kind == 0:
        return draw(st.integers())  # malformed non-mapping
    if kind == 1:
        return {"status": draw(_STATUSES)}
    if kind == 2:
        return {}  # mapping without status
    if kind == 3:
        return {"status": draw(st.one_of(st.integers(), st.none(), st.binary()))}
    return {"status": draw(_STATUSES), "reason": draw(st.text(max_size=8))}


def _ranked(entry: object, ranks) -> int:
    return gap_rank(entry.get("status"), ranks) if isinstance(entry, dict) else 0


# --- lattice algebra -------------------------------------------------------

@given(st.lists(entries(), max_size=8))
def test_join_never_drops_worst_gap(pool: list) -> None:
    """Joined rank >= every individual rank: a confirmed gap is never erased."""
    joined = join_receipts(pool, VISIBILITY_GAP_RANK)
    worst = max((_ranked(e, VISIBILITY_GAP_RANK) for e in pool), default=0)
    if worst:
        assert joined is not None and joined.rank >= worst


@given(st.lists(entries(), max_size=8))
def test_join_is_upper_bound_of_each_prefix(pool: list) -> None:
    """Monotone in accumulation: rank never decreases as entries are appended."""
    acc: StageReceipt | None = None
    prev_rank = 0
    for e in pool:
        acc = join(acc, StageReceipt.from_entry(e, VISIBILITY_GAP_RANK))
        assert receipt_rank(acc) >= prev_rank
        prev_rank = receipt_rank(acc)


@given(entries())
def test_join_idempotent(entry: object) -> None:
    r = StageReceipt.from_entry(entry, VISIBILITY_GAP_RANK)
    assert join(r, r) is r


@given(entries(), entries())
def test_join_commutes_in_rank(a: object, b: object) -> None:
    """On the rank lattice the join is commutative (tie-breaking may differ, rank may not)."""
    ra, rb = (StageReceipt.from_entry(x, VISIBILITY_GAP_RANK) for x in (a, b))
    assert receipt_rank(join(ra, rb)) == receipt_rank(join(rb, ra))


@given(st.lists(entries(), min_size=1, max_size=8))
def test_join_associative_in_rank(pool: list) -> None:
    receipts = [StageReceipt.from_entry(e, VISIBILITY_GAP_RANK) for e in pool]
    left = receipts[0]
    for r in receipts[1:]:
        left = join(left, r)
    # reassociate: join(left-half, right-half-fold) — same max rank regardless of grouping
    mid = len(receipts) // 2 or 1
    a = None
    for r in receipts[:mid]:
        a = join(a, r)
    b = None
    for r in receipts[mid:]:
        b = join(b, r)
    assert receipt_rank(join(a, b)) == receipt_rank(left)


@given(_STEP_STATUSES)
def test_gap_rank_unknown_is_zero(status: str) -> None:
    """Statuses outside the rank table carry no known gap, on both rank tables."""
    if status not in STEP_GAP_RANK:
        assert gap_rank(status, STEP_GAP_RANK) == 0
    if status not in INPUT_GAP_RANK:
        assert gap_rank(status, INPUT_GAP_RANK) == 0


@given(st.one_of(st.integers(), st.binary(), st.none(), st.lists(st.integers())))
def test_gap_rank_non_string_is_zero(status: object) -> None:
    assert gap_rank(status, VISIBILITY_GAP_RANK) == 0


@given(st.lists(entries(), max_size=8))
def test_malformed_entries_never_create_gap(pool: list) -> None:
    """Non-mapping/malformed entries are rank-0 noise: they must not manufacture a gap."""
    clean = [e for e in pool if isinstance(e, dict) and isinstance(e.get("status"), str)]
    noisy = join_receipts(pool, VISIBILITY_GAP_RANK)
    pure = join_receipts(clean, VISIBILITY_GAP_RANK)
    assert receipt_rank(noisy) == receipt_rank(pure)


@given(st.lists(entries(), max_size=4))
def test_benign_later_observation_cannot_raise_or_lower_gap(pool: list) -> None:
    """Appending a rank-0/complete observation after the pool never erases the worst gap."""
    base = join_receipts(pool, VISIBILITY_GAP_RANK)
    extended = join_receipts([*pool, {"status": "complete"}], VISIBILITY_GAP_RANK)
    if receipt_rank(base) >= VISIBILITY_GAP_RANK["partial"]:
        assert receipt_rank(extended) == receipt_rank(base)


# --- visibility: exhaustive claims blocked by gaps -------------------------

_CLAIMS = sorted(vis._CLAIM_REQUIREMENTS)
_LEVELS = st.sampled_from(sorted(vis.VISIBILITY_LEVELS))


def _assessment_for(source_levels: dict[str, str]) -> dict:
    sources = {
        name: {"visibility": lvl, "why": [], "inputs_seen": []}
        for name, lvl in source_levels.items()
    }
    return {"sources": sources}


@given(
    st.fixed_dictionaries(
        {
            name: _LEVELS
            for name, _ in vis._SOURCE_EVALUATORS
        }
    )
)
def test_insufficient_source_always_blocks_dependent_claims(levels: dict[str, str]) -> None:
    """Mandatory gap check: any required source in _INSUFFICIENT ⇒ claim blocked. No exception."""
    result = vis.reassess_claims(_assessment_for(levels))
    blocked = set(result["blocked_claims"])
    for claim, needs in vis._CLAIM_REQUIREMENTS.items():
        insufficient = any(levels.get(s) in vis.INSUFFICIENT for s in needs)
        if insufficient:
            assert claim in blocked, f"{claim} must be blocked by insufficient source"
        claims_info = result["claims"][claim]
        assert claims_info["eligible"] == (claim not in blocked)


@given(
    st.fixed_dictionaries(
        {name: _LEVELS for name, _ in vis._SOURCE_EVALUATORS}
    )
)
def test_unassessed_source_blocks_exhaustive_claims(levels: dict[str, str]) -> None:
    """unknown (unassessed) is not a pass: exhaustive claims depending on it are blocked."""
    result = vis.reassess_claims(_assessment_for(levels))
    blocked = set(result["blocked_claims"])
    for claim, needs in vis._CLAIM_REQUIREMENTS.items():
        if any(levels.get(s) == vis.VIS_UNKNOWN for s in needs):
            assert claim in blocked


@given(
    st.fixed_dictionaries(
        {name: _LEVELS for name, _ in vis._SOURCE_EVALUATORS}
    )
)
def test_claim_unblocked_only_when_all_sources_complete(levels: dict[str, str]) -> None:
    """Positive direction: a claim is eligible only when every required source is complete."""
    result = vis.reassess_claims(_assessment_for(levels))
    blocked = set(result["blocked_claims"])
    for claim, needs in vis._CLAIM_REQUIREMENTS.items():
        if claim not in blocked:
            assert all(levels.get(s) == vis.VIS_COMPLETE for s in needs)


@given(
    st.fixed_dictionaries(
        {name: _LEVELS for name, _ in vis._SOURCE_EVALUATORS}
    )
)
def test_degraded_iff_any_claim_blocked(levels: dict[str, str]) -> None:
    result = vis.reassess_claims(_assessment_for(levels))
    assert result["degraded"] == bool(result["blocked_claims"])


@given(st.data())
def test_partial_counted_as_insufficient(data: st.DataObject) -> None:
    """partial is the sneakiest gap (analyser 'succeeded' but truncated): pin it into
    the insufficient set for every claim's sources."""
    name = data.draw(st.sampled_from([n for n, _ in vis._SOURCE_EVALUATORS]))
    claim = data.draw(st.sampled_from(_CLAIMS))
    needs = vis._CLAIM_REQUIREMENTS[claim]
    if name not in needs:
        return
    levels = {n: vis.VIS_COMPLETE for n, _ in vis._SOURCE_EVALUATORS}
    levels[name] = vis.VIS_PARTIAL
    result = vis.reassess_claims(_assessment_for(levels))
    assert claim in result["blocked_claims"]

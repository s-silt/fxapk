from itertools import permutations

from fxapk.core.coverage_lattice import (
    INPUT_GAP_RANK, STEP_GAP_RANK, VISIBILITY_GAP_RANK, OrderedVisibilityRule, StageReceipt,
    evaluate_ordered_rules, join, join_receipts,
)
from fxapk.core.pipeline import _PipelineState, _stage_visibility
from fxapk.dynamic.merge import _retain_input_receipt, _retain_merge_steps


def _r(status, reason=None):
    return StageReceipt.from_entry({"status": status, "reason": reason}, STEP_GAP_RANK)


def test_join_rank_lattice_laws():
    rs = [_r("ok"), _r("skipped"), _r("error"), None]
    for a in rs:
        assert join(a, a) is a or (a is not None and a.rank == 0)
        for b in rs:
            assert (join(a, b) or _r("ok")).rank == (join(b, a) or _r("ok")).rank
            for c in rs:
                assert join(join(a, b), c) == join(a, join(b, c))


def test_strong_gap_survives_success_any_replay_order():
    for order in permutations([_r("ok"), _r("error", "boom"), _r("skipped")]):
        acc = None
        for r in order + order:  # replay
            acc = join(acc, r)
        assert acc.status == "error" and acc.reason == "boom"


def test_prior_on_tie_and_payload_kept():
    prior = {"status": "partial", "reason": "first", "extra": 1}
    assert _retain_input_receipt(prior, {"status": "partial", "reason": "second"}) == prior
    assert _retain_input_receipt(prior, {"status": "ok"}) == prior
    cur = {"status": "unavailable", "reason": "x"}
    assert _retain_input_receipt(prior, cur) is cur
    assert _retain_input_receipt({"status": "weird"}, {"status": "ok"}) == {"status": "ok"}
    assert _retain_input_receipt("malformed", cur) is cur


def test_merge_steps_keeps_prior_only_and_worst():
    prior = {"a": {"status": "error", "reason": "p"}, "b": {"status": "skipped"}, "gone": {"status": "ok"}}
    cur = {"a": {"status": "ok"}, "b": {"status": "skipped", "reason": "late"}, "c": {"status": "ok"}}
    out = _retain_merge_steps(prior, cur)
    assert out == {"a": {"status": "error", "reason": "p"}, "b": {"status": "skipped"},
                   "gone": {"status": "ok"}, "c": {"status": "ok"}}
    assert INPUT_GAP_RANK["unavailable"] > INPUT_GAP_RANK["partial"]


def _visibility_state(rows):
    state = _PipelineState(ctx=None, config=None, platform="android", capabilities=set(), analyzer_status=rows)
    _stage_visibility(state)
    return state.meta


def test_stage_visibility_flags_exact_manifest_error():
    meta = _visibility_state([{"name": "manifest", "status": "error", "error": "boom"}])
    assert meta["manifest_analysis_failed"] is True


def test_stage_visibility_ignores_skipped_manifest_and_unrelated_error():
    meta = _visibility_state([{"name": "manifest", "status": "skipped"}, {"name": "endpoints", "status": "error"}])
    assert "manifest_analysis_failed" not in meta


def _v(status, reason=None):
    return StageReceipt.from_entry({"status": status, "reason": reason}, VISIBILITY_GAP_RANK)


def test_visibility_lattice_monotone_no_signal_is_unobserved():
    """无信号 = 未观测（None/unknown），绝不等于 confirmed complete。"""
    assert join_receipts([], VISIBILITY_GAP_RANK) is None
    assert join_receipts("not-a-list", VISIBILITY_GAP_RANK) is None
    assert join_receipts(None, VISIBILITY_GAP_RANK) is None
    assert join_receipts(["malformed", 7], VISIBILITY_GAP_RANK) is None  # 全部非 mapping → rank 0
    assert join_receipts([{"status": "unknown"}], VISIBILITY_GAP_RANK).rank == 0


def test_visibility_join_never_erases_confirmed_gap():
    """确证不完整不可被后续的 complete/良性信号抵消——任意顺序、重复回放均成立。"""
    complete = {"status": "complete"}
    for gap in ("partial", "opaque", "stub_only", "unavailable", "timeout", "failed"):
        gap_entry = {"status": gap, "reason": "seen"}
        for order in permutations([complete, gap_entry]):
            acc = None
            for entry in order + order:  # replay
                acc = join(acc, StageReceipt.from_entry(entry, VISIBILITY_GAP_RANK))
            assert acc.status == gap and acc.reason == "seen"


def test_visibility_worst_gap_wins_and_tie_prefers_earlier():
    """最坏确证缺口胜出；同档冲突时先到的（优先级高的）理由保留。"""
    entries = [
        {"status": "partial", "reason": "first-partial"},
        {"status": "unavailable", "reason": "confirmed-down"},
        {"status": "complete"},
    ]
    reduced = join_receipts(entries, VISIBILITY_GAP_RANK)
    assert reduced.status == "unavailable" and reduced.reason == "confirmed-down"

    tie = join_receipts(
        [{"status": "partial", "reason": "early"}, {"status": "partial", "reason": "late"}],
        VISIBILITY_GAP_RANK,
    )
    assert tie.reason == "early"


def test_visibility_join_idempotent_and_associative():
    rs = [_v("complete"), _v("partial", "p"), _v("unavailable", "u"), None]
    for a in rs:
        for b in rs:
            assert (join(a, b) or _v("complete")).rank == (join(b, a) or _v("complete")).rank
            for c in rs:
                assert join(join(a, b), c) == join(a, join(b, c))


def test_confirmed_incomplete_distinct_from_unobserved():
    """confirmed incomplete（rank>0）与 unobserved（None/rank 0）在格点上严格可区分。"""
    assert VISIBILITY_GAP_RANK["complete"] > 0
    assert all(VISIBILITY_GAP_RANK[gap] > VISIBILITY_GAP_RANK["complete"]
               for gap in ("partial", "opaque", "stub_only", "unavailable", "timeout", "failed"))
    unobserved = join_receipts([], VISIBILITY_GAP_RANK)
    confirmed = join_receipts([{"status": "complete"}], VISIBILITY_GAP_RANK)
    assert unobserved is None and confirmed is not None and confirmed.status == "complete"


def test_ordered_rules_first_terminal_wins_and_keeps_prior_notes():
    rules = (
        OrderedVisibilityRule("absent", lambda m: None),
        OrderedVisibilityRule("context", lambda m: {"note": "ctx"}),
        OrderedVisibilityRule("gap", lambda m: {"status": "partial", "why": ["gap"]}),
        OrderedVisibilityRule("later", lambda m: {"status": "unavailable", "note": "late"}),
    )
    hit, notes = evaluate_ordered_rules({}, rules)
    assert hit["status"] == "partial"
    assert notes == ["ctx"]


def test_ordered_rules_without_terminal_do_not_invent_status():
    hit, notes = evaluate_ordered_rules({}, (OrderedVisibilityRule("ctx", lambda m: {"note": "n"}),))
    assert hit is None
    assert notes == ["n"]

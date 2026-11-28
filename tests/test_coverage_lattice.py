from itertools import permutations

from fxapk.core.coverage_lattice import INPUT_GAP_RANK, STEP_GAP_RANK, StageReceipt, join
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

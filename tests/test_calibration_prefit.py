"""Tests use only artificial masks or published aggregate counts; no case artifacts."""

from __future__ import annotations

import json
from itertools import product
from typing import Any

import pytest

from fxapk.calibration.prefit import Bucket, probe_separability, run_prefit_separability_probe


def inputs(**overrides: Any) -> dict[str, Any]:
    return {
        "feature_names": ("risk_a", "risk_b", "control"),
        "risk_mask": 3,
        "positives": (1,),
        "lawful": (2, 4),
        "buckets": (Bucket(1, 0, 1), Bucket(2, 1, 3), Bucket(4, 999, 0)),
        "primary_targets": (1,),
        "review_targets": (2,),
        "benign_total": 1000,
        **overrides,
    }


def test_irrelevant_high_noise_bucket_does_not_block_and_json_roundtrips() -> None:
    out = probe_separability(**inputs())
    assert out.passed and not out.reasons
    heads = json.loads(json.dumps(out.as_dict()))["heads"]
    assert heads[1]["covered_target_benign_ppm_floor"] == 1000
    assert heads[1]["top_buckets"][0]["positive"] == 3
    assert heads[1]["top_buckets"][0]["features"] == ["risk_b"]


def test_policy_subset_ignores_nonrisk_but_records_both_sides() -> None:
    out = probe_separability(**inputs(positives=(1,), lawful=(7, 7)))
    assert out.reasons == ("l1:risk_subset_conflicts",)
    assert out.distinct_l1_conflict_pairs == 1
    w = out.top_l1_conflicts[0]
    assert (w.positive_mask, w.lawful_mask) == (1, 7)
    assert (w.positive_index, w.lawful_index) == (0, 0)
    assert w.positive_plane_mask is None
    assert w.remaining_plane_mask is None
    assert w.missing_plane_count is None
    assert w.shared_risk_features == ("risk_a",)
    assert w.additional_lawful_risk_features == ("risk_b",)
    assert w.positive_nonrisk_features == ()
    assert w.lawful_nonrisk_features == ("control",)


def test_new_public_name_is_compatible_and_indices_refer_to_input_order() -> None:
    assert probe_separability is run_prefit_separability_probe
    out = run_prefit_separability_probe(**inputs(positives=(3, 1, 1), lawful=(4, 7, 7)))
    assert out.distinct_l1_conflict_pairs == 2
    index_pairs = tuple((w.positive_index, w.lawful_index) for w in out.top_l1_conflicts)
    assert index_pairs == ((1, 1), (0, 1))
    witness = json.loads(json.dumps(out.as_dict()))["top_l1_conflicts"][0]
    assert witness["positive_index"] == 1
    assert witness["lawful_index"] == 1


def test_missing_planes_count_same_plane_once_and_ignore_nonrisk_bits() -> None:
    out = run_prefit_separability_probe(
        **inputs(
            feature_names=("risk_a", "risk_b", "control", "risk_c"),
            risk_mask=11,
            feature_plane_bits=(1, 1, 0, 8),
            positives=(7, 11),
            lawful=(15,),
        )
    )
    w_missing, w_quorum = out.top_l1_conflicts
    assert (w_missing.positive_plane_mask, w_missing.remaining_plane_mask) == (1, 8)
    assert w_missing.missing_plane_count == 1
    assert (w_quorum.positive_plane_mask, w_quorum.remaining_plane_mask) == (9, 0)
    assert w_quorum.missing_plane_count == 0
    assert not out.passed  # Meeting the optional quorum does not waive subset policy.


def test_absent_plane_map_is_unknown_but_declared_zero_map_is_measured() -> None:
    out = run_prefit_separability_probe(
        **inputs(
            feature_plane_bits=(0, 0, 0),
            min_planes=3,
            positives=(0,),
            lawful=(3,),
        )
    )
    w = out.top_l1_conflicts[0]
    assert (w.positive_plane_mask, w.remaining_plane_mask, w.missing_plane_count) == (0, 0, 3)


def test_nonrisk_bit_on_positive_does_not_save_risk_subset() -> None:
    out = probe_separability(**inputs(positives=(5,), lawful=(1,)))
    assert out.top_l1_conflicts[0].positive_nonrisk_features == ("control",)
    assert not out.passed


def test_empty_positive_mask_and_bound_witnesses_without_suppressing_counts() -> None:
    out = probe_separability(**inputs(positives=tuple(range(8)), lawful=tuple(range(8))))
    expected = sum((p & 3 & ~n) == 0 for p, n in product(range(8), repeat=2))
    assert out.distinct_l1_conflict_pairs == expected > 10
    assert len(out.top_l1_conflicts) == 10
    assert out.top_l1_conflicts[0].shared_risk_features == ()


def test_logical_subset_not_arithmetic_less_equal() -> None:
    assert probe_separability(**inputs(positives=(1,), lawful=(2,))).passed


def test_joint_floor_blocks_even_if_individual_buckets_pass() -> None:
    out = probe_separability(
        **inputs(
            buckets=(Bucket(1, 2, 1), Bucket(2, 2, 1)),
            other_benign=996,
            review_targets=(1, 2),
            primary_limit_ppm=2000,
        )
    )
    assert out.reasons == ("review:target_union_over_budget",)
    assert out.heads[1].covered_target_benign_ppm_floor == 4000


def test_check_exact_not_truncated_ppm_and_inclusive_limit() -> None:
    out = probe_separability(
        **inputs(
            buckets=(Bucket(1, 1, 1),),
            other_benign=2855,
            benign_total=2856,
            review_targets=(1,),
        )
    )
    assert out.heads[0].covered_target_benign_ppm_floor == 350
    assert not out.passed  # 350.14... ppm
    out = probe_separability(
        **inputs(
            buckets=(Bucket(1, 7, 1),),
            other_benign=19993,
            benign_total=20000,
            review_targets=(1,),
        )
    )
    assert out.passed  # exactly 350 ppm


@pytest.mark.parametrize(("benign", "floor"), [(843, 5840), (925, 6408)])
def test_historical_aggregate_noise_only_not_current_training(benign: int, floor: int) -> None:
    # The previous 24-column (925) and wider (843) diagnostics used different
    # projections. Keep them independent; do not assert 4158 for the wider one.
    support = 4158 if benign == 925 else 1  # one illustrative positive for the 843 aggregate
    out = probe_separability(
        **inputs(
            buckets=(Bucket(1, 0, 1), Bucket(2, benign, support)),
            benign_total=144349,
            other_benign=144349 - benign,
        )
    )
    assert out.reasons == ("review:target_union_over_budget",)
    assert out.heads[1].covered_target_benign_ppm_floor == floor


def test_partial_counts_and_missing_target_never_imply_zero_positive_or_negative() -> None:
    out = probe_separability(
        **inputs(
            buckets=(Bucket(1, 0, 1),),
            other_benign=1000,
        )
    )
    assert not out.passed
    assert out.reasons == ("review:missing_target_buckets",)
    assert out.heads[1].missing_target_count == 1
    assert out.omitted_non_target_benign == 1000
    assert not out.heads[1].top_buckets


def test_missing_required_targets_or_labeled_arm_block_and_zero_support_blocks() -> None:
    out = probe_separability(**inputs(primary_targets=(), review_targets=(4,), positives=()))
    assert set(out.reasons) == {
        "primary:missing_target_contract",
        "review:target_without_positive_support",
        "review:target_union_over_budget",
        "l1:missing_labeled_arm",
    }


@pytest.mark.parametrize(
    "bad",
    [
        {"feature_names": ("risk_a", "risk_a")},
        {"feature_names": ()},
        {"risk_mask": 8},
        {"risk_mask": 0},
        {"risk_mask": True},
        {"feature_plane_bits": (1, 2)},
        {"feature_plane_bits": [1, 2, 0]},
        {"feature_plane_bits": (1, True, 0)},
        {"feature_plane_bits": (1, 3, 0)},
        {"feature_plane_bits": (1, 2, 4)},
        {"feature_plane_bits": (1, 2**256, 0)},
        {"min_planes": True},
        {"min_planes": -1},
        {"lawful": (False,)},
        {"positives": (1.0,)},
        {"primary_targets": (8,)},
        {"review_targets": (1, 1)},
        {"benign_total": False},
        {"benign_total": 0},
        {"benign_total": 2**63},
        {"review_limit_ppm": 3500.0},
        {"other_benign": False},
        {"primary_limit_ppm": -1},
        {"buckets": (Bucket(1, 0, 1),)},  # incomplete negative census, no declared complement
        {"other_benign": 1},
        {"buckets": (Bucket(1, 1000, 1), Bucket(1, 0, 0))},
        {"buckets": (Bucket(0, True, 1),)},
        {"buckets": (Bucket(1, 1000, False),)},
    ],
)
def test_invalid_inputs_do_not_yield_a_pass(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        probe_separability(**inputs(**bad))

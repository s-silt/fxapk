"""R&D-5 pinned policy, used only for ordering human review."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from functools import lru_cache
from importlib.resources import files
from typing import cast

_POLICY_SHA = "3f93a1582e0dc81de7e15b319c5764731cac393570802bcdc45e4caee68fef1a"
TIER_SUPPRESSED_NOISE = 0
TIER_STANDARD_REVIEW = 1
TIER_HIGH_PRIORITY = 2
TIER_TOP_PRIORITY = 3
SUBSCORE_MIN = 0
SUBSCORE_MAX = 99_999
TIER_STRIDE = 100_000


@lru_cache(maxsize=1)
def _weights() -> Mapping[str, int] | None:
    try:
        with files("fxapk").joinpath("rules", "actionability_policy.v1.json").open("rb") as stream:
            raw = stream.read(4097)
        if len(raw) > 4096 or hashlib.sha256(raw).hexdigest() != _POLICY_SHA:
            return None
        return cast("Mapping[str, int]", json.loads(raw)["weights"])
    except (OSError, ValueError, KeyError):
        return None


def advisory_priority(
    *, jurisdiction: int, authenticated: bool, hop_depth: int
) -> dict[str, str | int] | None:
    """Rank known review cues; missing dimensions remain neutral."""
    weights = _weights()
    if weights is None:
        return None
    _tier, _, score = _compute_exact_tier_and_score_fast(
        {
            "is_shared_sdk_or_public_vendor": 0,
            "is_intercept_or_sinkhole_ip": 0,
            "is_business_endpoint_runtime_bound": 0,
            "jurisdiction": jurisdiction if jurisdiction in (0, 2) else 1,
            "anchor_type": 4,
            "return_sha256_valid": int(authenticated),
            "return_chain_linked": int(authenticated),
            "is_hop2_origin_idc": 0,
            "is_passive_origin_weak_candidate": 0,
            "icp_present": 0,
            "multi_source_corroborated": 0,
            "has_tls_or_cert_binding": 0,
            "has_billing_or_account_handle": 0,
            "estimated_turnaround_bucket": 2,
            "hop_depth": max(0, min(3, hop_depth)),
            "prior_failed_ratio_bucket": 0,
            "is_modified_runtime_only": 0,
        },
        weights,
    )
    return {"evidence_level": "heuristic_candidate", "policy": "rd5.v1", "priority_score": score}


def _compute_exact_tier_and_score_ints(
    w_bias: int,
    w_biz: int,
    w_dom: int,
    w_unk: int,
    w_scoped: int,
    w_direct: int,
    w_edge_orig: int,
    w_hop1_ret: int,
    w_hop2_idc: int,
    w_icp: int,
    w_cor: int,
    w_tls: int,
    w_acct: int,
    w_tfast: int,
    w_tmed: int,
    w_hd_pen: int,
    w_pf_pen: int,
    w_mod_pen: int,
    w_pw_pen: int,
    w_dom_syn: int,
    w_hop2_syn: int,
    is_sdk: int,
    is_sink: int,
    f_biz: int,
    f_jur: int,
    f_anc: int,
    f_sha: int,
    f_chain: int,
    f_h2: int,
    f_pw: int,
    f_icp: int,
    f_cor: int,
    f_tls: int,
    f_acct: int,
    f_turn: int,
    f_hd: int,
    f_pf: int,
    f_mod: int,
) -> tuple[int, int, int]:
    """Single-source-of-truth exact integer kernel (100% isomorphic to Z3)."""
    is_noise = is_sdk == 1 or is_sink == 1
    has_verified_return = f_sha == 1 and f_chain == 1
    verified_hop2_flag = f_h2 == 1 and has_verified_return
    is_verified_hop2_origin = verified_hop2_flag and f_anc == 2 and f_hd >= 2
    is_domestic = f_jur == 2
    is_unknown_jur = f_jur == 1
    is_scoped_anchor = f_anc == 3
    is_direct_origin = f_anc == 2
    is_edge_with_origin = f_anc == 1
    is_passive_weak = f_pw == 1

    # Priority tier gate (must match Z3 z3_tier_and_score verbatim).
    if is_noise:
        tier = TIER_SUPPRESSED_NOISE
    elif is_verified_hop2_origin:
        tier = TIER_TOP_PRIORITY
    elif (is_domestic and is_scoped_anchor) or (
        is_domestic and is_direct_origin and f_biz == 1 and not is_passive_weak
    ):
        tier = TIER_HIGH_PRIORITY
    else:
        tier = TIER_STANDARD_REVIEW

    # Exact integer MDP subscore (must match Z3 z3_tier_and_score verbatim).
    raw_sub = (
        w_bias
        + w_biz * f_biz
        + (w_dom if is_domestic else 0)
        + (w_unk if is_unknown_jur else 0)
        + (w_scoped if is_scoped_anchor else 0)
        + (w_direct if is_direct_origin else 0)
        + (w_edge_orig if is_edge_with_origin else 0)
        + (w_hop1_ret if has_verified_return else 0)
        + (w_hop2_idc if verified_hop2_flag else 0)
        + w_icp * f_icp
        + w_cor * f_cor
        + w_tls * f_tls
        + w_acct * f_acct
        + (w_tfast if f_turn == 0 else 0)
        + (w_tmed if f_turn == 1 else 0)
        - w_hd_pen * f_hd
        - w_pf_pen * f_pf
        - w_mod_pen * f_mod
        - (w_pw_pen if (is_passive_weak and not has_verified_return) else 0)
        + (w_dom_syn if (is_domestic and is_scoped_anchor) else 0)
        + (w_hop2_syn if is_verified_hop2_origin else 0)
    )

    if is_noise:
        clamped_sub = SUBSCORE_MIN
    elif raw_sub < SUBSCORE_MIN:
        clamped_sub = SUBSCORE_MIN
    elif raw_sub > SUBSCORE_MAX:
        clamped_sub = SUBSCORE_MAX
    else:
        clamped_sub = raw_sub

    return tier, clamped_sub, tier * TIER_STRIDE + clamped_sub


def _compute_exact_tier_and_score_fast(
    state: Mapping[str, int],
    weights: Mapping[str, int],
) -> tuple[int, int, int]:
    """Internal exact integer kernel for pre-validated state & weights (100% isomorphic to Z3)."""
    return _compute_exact_tier_and_score_ints(
        weights["bias"],
        weights["w_business_runtime"],
        weights["w_domestic"],
        weights["w_unknown_jurisdiction"],
        weights["w_scoped_account_bucket"],
        weights["w_direct_origin_idc"],
        weights["w_edge_with_origin"],
        weights["w_hop1_verified_return"],
        weights["w_hop2_origin_idc"],
        weights["w_icp_present"],
        weights["w_multi_source_corroborated"],
        weights["w_tls_or_cert_binding"],
        weights["w_account_handle"],
        weights["w_turnaround_fast"],
        weights["w_turnaround_medium"],
        weights["w_hop_depth_penalty"],
        weights["w_prior_fail_penalty"],
        weights["w_modified_runtime_only_penalty"],
        weights["w_passive_weak_penalty"],
        weights["w_domestic_scoped_synergy"],
        weights["w_hop2_verified_synergy"],
        state["is_shared_sdk_or_public_vendor"],
        state["is_intercept_or_sinkhole_ip"],
        state["is_business_endpoint_runtime_bound"],
        state["jurisdiction"],
        state["anchor_type"],
        state["return_sha256_valid"],
        state["return_chain_linked"],
        state["is_hop2_origin_idc"],
        state["is_passive_origin_weak_candidate"],
        state["icp_present"],
        state["multi_source_corroborated"],
        state["has_tls_or_cert_binding"],
        state["has_billing_or_account_handle"],
        state["estimated_turnaround_bucket"],
        state["hop_depth"],
        state["prior_failed_ratio_bucket"],
        state["is_modified_runtime_only"],
    )

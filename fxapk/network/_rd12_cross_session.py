"""Bounded, advisory-only flow-window scoring."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files

POLICY_NAME = "cross_session_window_policy.v1.json"
_POLICY_DIGEST = "6e5f7d03128d1cdfaa302f04b21c7253493c66746150cc220de160a2888c2d68"
_SCHEMA = "fxapk.cross_session_window_policy.v1"
_WIDTHS = (16, 64)
_QUALITY_CAP = 2499


@dataclass(frozen=True, slots=True)
class Flow:
    session: int
    time_ms: int
    uid: int | None
    status: str
    rd2_bp: int | None
    up_bytes: int
    down_bytes: int
    median_packet: int


def _bounded(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


@lru_cache(maxsize=1)
def _policy() -> tuple[tuple[int, ...], int, int] | None:
    try:
        with files("fxapk").joinpath("rules", POLICY_NAME).open("rb") as stream:
            raw = stream.read(4097)
        if len(raw) > 4096 or hashlib.sha256(raw).hexdigest() != _POLICY_DIGEST:
            return None
        envelope = json.loads(raw)
        if envelope["schema"] != _SCHEMA:
            return None
        data = envelope["data"]
        table = data["table_bp"]
        if (data["widths"] != list(_WIDTHS) or data["quality_cap_bp"] != _QUALITY_CAP
                or type(table) is not list or len(table) != 256
                or not all(_bounded(v, 0, 10000) for v in table)
                or not _bounded(data["max_missing_bp"], 1, 4999)
                or not _bounded(data["decision_bp"], _QUALITY_CAP + 1, 10000)):
            return None
        return tuple(table), data["max_missing_bp"], data["decision_bp"]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def gate(bound, missing, count, limit, estimate, choose):
    """Sealed numerical guard, shared by deployed evaluation and symbolic proof."""
    cap = choose(missing * 10000 > count * limit, _QUALITY_CAP, 10000)
    capped = choose(estimate < cap, estimate, cap)
    return choose(bound, capped, 0)


def _choose(condition: bool, a: int, b: int) -> int:
    return a if condition else b


def review_window(flows: tuple[Flow, ...], *, target_uid: int | None) -> dict[str, object]:
    """Apply the sealed policy only to one ordered, independently UID-bound window."""
    count = len(flows)
    result: dict[str, object] = {
        "kind": "auxiliary_review",
        "status": "unassessed",
        "flow_count": count,
        "confidence_bp": None,
        "review_candidate": False,
        "closure_upgrade_allowed": False,
        "uid_override_allowed": False,
    }
    if count > _WIDTHS[-1]:
        return {**result, "status": "budget_exceeded"}
    if count not in _WIDTHS:
        return {**result, "status": "short_window"}
    if not _bounded(target_uid, 0, (1 << 31) - 1):
        return {**result, "status": "uid_unbound"}
    prior = -1
    gaps: list[int] = []
    sizes: list[int] = []
    scores: list[int] = []
    up = down = truncated = 0
    session = flows[0].session
    hour: int | None = None
    for item in flows:
        if not _bounded(item.uid, 0, (1 << 31) - 1) or item.uid != target_uid:
            return {**result, "status": "uid_unbound"}
        if (not _bounded(item.session, 0, (1 << 31) - 1) or item.session != session
                or not _bounded(item.time_ms, 0, (1 << 52) - 1) or item.time_ms < prior
                or item.status not in ("assessed", "truncated", "unassessed")
                or not _bounded(item.up_bytes, 0, (1 << 40) - 1)
                or not _bounded(item.down_bytes, 0, (1 << 40) - 1)
                or not _bounded(item.median_packet, 0, 65535)):
            return {**result, "status": "invalid_window"}
        item_hour = item.time_ms // 3_600_000
        if hour is None:
            hour = item_hour
        elif item_hour != hour:
            return {**result, "status": "cross_hour_window"}
        if item.status == "assessed":
            if item.rd2_bp is None or not _bounded(item.rd2_bp, 0, 10000):
                return {**result, "status": "invalid_window"}
            scores.append(item.rd2_bp)
        elif item.rd2_bp is not None:
            return {**result, "status": "invalid_window"}
        elif item.status == "truncated":
            truncated += 1
        if prior >= 0:
            gaps.append(item.time_ms - prior)
        prior = item.time_ms
        sizes.append(item.median_packet)
        up += item.up_bytes
        down += item.down_bytes

    missing = count - len(scores)
    result.update(
        binding_satisfied=True,
        assessed_flows=len(scores),
        unassessed_flows=missing - truncated,
        truncated_flows=truncated,
        rd2_mean_bp=sum(scores) // len(scores) if scores else None,
    )
    if not scores:
        return result
    policy = _policy()
    if policy is None:
        return {**result, "status": "policy_unavailable"}
    table, missing_limit, threshold = policy
    sizes.sort()
    gaps.sort()
    base = sum(scores) // len(scores)
    up_fraction = up * 4 // max(1, up + down)
    spread = (sizes[3 * count // 4] - sizes[count // 4]) * 4 // max(1, sizes[count // 2])
    gap_ratio = gaps[len(gaps) // 2] * 4 // max(1, gaps[3 * len(gaps) // 4])
    index = (
        (min(3, base // 2500) * 4 + min(3, up_fraction)) * 4 + min(3, spread)
    ) * 4 + min(3, gap_ratio)
    capped = missing * 10000 > count * missing_limit
    score = gate(bool(scores), missing, count, missing_limit, table[index], _choose)
    return {
        **result,
        "status": "quality_capped" if capped else "assessed",
        "confidence_bp": score,
        "review_candidate": score >= threshold,
    }

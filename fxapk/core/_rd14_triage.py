"""Rank only already admitted lead IDs within pinned R&D-5 priority order."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any

HEX = re.compile(r"[a-f0-9]{64}\Z")
_POLICY_SHA256 = "7034e9c19859bef344687b2715fa823a7c49d80ca1fa84b3db33c31a836ab290"
_POLICY_BYTES = 565
_MAX_LEADS = 1024

SCHEMA = "fxapk.lead_triage_meta_policy.v1"
POLICY = "lead_triage_meta_policy.v1.json"
SIGNALS = (
    "native_crypto",
    "flow_protocol",
    "ciphertext_preclassifier",
    "dex_slice",
    "actionability",
    "app_type",
    "linkage",
    "repack",
    "algorithmic_domain",
    "response_panel",
    "cert_template",
)
STRIDE = 65536


@dataclass(frozen=True, slots=True)
class Lead:
    lead_id: str
    rd5_score: int
    signals: tuple[int | None, ...]
    public_host: bool = False
    repack_host: bool = False
    cohost_only_other_port: bool = False
    modified_only: bool = False
    prior_gap_mask: int = 0
    current_gap_mask: int = 0


def integer(value: object, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("integer outside the admitted range")
    return value


def _decode_policy(raw: bytes) -> tuple[tuple[int, ...], ...]:
    # Exact sealed bytes also forbid edits, ambiguous JSON and duplicate keys.
    if len(raw) != _POLICY_BYTES or hashlib.sha256(raw).hexdigest() != _POLICY_SHA256:
        raise ValueError("RD14 policy integrity mismatch")
    obj = json.loads(raw)
    if not isinstance(obj, dict) or obj.get("schema") != SCHEMA:
        raise ValueError("invalid RD14 policy")
    data = obj.get("data")
    if (not isinstance(data, dict) or set(data) != {"signals", "weights", "stride"}
            or data["signals"] != list(SIGNALS) or data["stride"] != STRIDE):
        raise ValueError("unknown signal contract")
    weights = data["weights"]
    if not isinstance(weights, list) or len(weights) != len(SIGNALS):
        raise ValueError("wrong number of signal tables")
    result: list[tuple[int, ...]] = []
    for row in weights:
        if not isinstance(row, list) or len(row) != 4:
            raise ValueError("wrong signal table length")
        result.append(tuple(integer(value, -768, 768) for value in row))
    return tuple(result)


@lru_cache(maxsize=1)
def load_policy() -> tuple[tuple[int, ...], ...] | None:
    """Only read the small packaged policy when ranking has a qualified input."""
    try:
        with files("fxapk").joinpath("rules", POLICY).open("rb") as stream:
            return _decode_policy(stream.read(_POLICY_BYTES + 1))
    except (OSError, ValueError):
        return None


def retained_gaps(prior, current):
    return prior | current


def priority(
    rd5, public, repack, other_port, modified, contribution, choose, coverage_mask=0
):
    noise = (rd5 < 100000) | public | repack | other_port
    tie_break = choose(modified | (coverage_mask != 0), 0, contribution + 16384)
    return choose(noise, 0, rd5 * STRIDE + tie_break)


def _choose(condition, a, b):
    return a if condition else b


def order_key(lead_id, score):
    return -score, lead_id


def emit(item, score):
    return {
        "lead_id": item.lead_id,
        "priority_q": score,
        "kind": "review_order",
        "prior_or_current_gap_mask": retained_gaps(
            item.prior_gap_mask, item.current_gap_mask
        ),
        "modified_only": item.modified_only,
    }


def rank(policy: tuple[tuple[int, ...], ...], existing: Iterable[Lead]) -> list[dict[str, Any]]:
    by_id: dict[str, tuple[Lead, int]] = {}
    for index, item in enumerate(existing):
        if index >= _MAX_LEADS:
            raise ValueError("too many lead records")
        if type(item.lead_id) is not str or not HEX.fullmatch(item.lead_id):
            raise ValueError("invalid existing lead ID")
        integer(item.rd5_score, 0, 399999)
        if item.rd5_score and item.rd5_score < 100000:
            raise ValueError("invalid R&D-5 score")
        flags = (
            item.public_host,
            item.repack_host,
            item.cohost_only_other_port,
            item.modified_only,
        )
        if (
            any(type(flag) is not bool for flag in flags)
            or type(item.signals) is not tuple
            or len(item.signals) != len(policy)
        ):
            raise ValueError("invalid flags or signals")
        delta = sum(
            row[integer(value, 0, 3)]
            for row, value in zip(policy, item.signals, strict=True)
            if value is not None
        )
        gaps = retained_gaps(
            integer(item.prior_gap_mask, 0, 255), integer(item.current_gap_mask, 0, 255)
        )
        if item.lead_id in by_id:
            if by_id[item.lead_id][0] != item:
                raise ValueError("conflicting snapshot for same ID")
            continue
        score = priority(item.rd5_score, *flags, delta, _choose, gaps)
        by_id[item.lead_id] = (item, score)
    ordered = sorted(
        by_id.values(), key=lambda pair: order_key(pair[0].lead_id, pair[1])
    )
    return [emit(item, score) for item, score in ordered]

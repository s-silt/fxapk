"""Conservative R&D-2 scoring from bounded direction/length metadata.

Unknown payload-based model features are free, not zero-filled. A class is
reported only if all completions of those features meet the pinned thresholds.
"""
from __future__ import annotations

import hashlib
import json
import math
from functools import lru_cache
from importlib.resources import files
from typing import Any

MAX_FLOW_SHAPE_PACKETS = 32
_MAX_WEIGHT_BYTES = 1024 * 1024
_WEIGHT_SHA = "eac2b6464014fa31288189061ae58113b5556fa6e20880f07c49eda62fc8eda3"


@lru_cache(maxsize=1)
def _model() -> dict[str, Any] | None:
    try:
        with files("fxapk").joinpath("rules", "flow_protocol_trees.v1.json").open("rb") as stream:
            raw = stream.read(_MAX_WEIGHT_BYTES + 1)
        if len(raw) > _MAX_WEIGHT_BYTES or hashlib.sha256(raw).hexdigest() != _WEIGHT_SHA:
            return None
        model = json.loads(raw)
        if model.get("schema_version") != "fxapk.flow_protocol_trees.v1":
            return None
        return model
    except (OSError, ValueError):
        return None


def _features(samples: tuple[tuple[int, int], ...], proto: str) -> dict[str, float]:
    sign = samples[0][0]
    directions = [d * sign for d, _ in samples]
    lengths = [n for _, n in samples]
    count = len(lengths)
    result = {
        f"dir_{i:02}": float(directions[i]) if i < count else 0.0
        for i in range(MAX_FLOW_SHAPE_PACKETS)
    }
    result.update({
        "client_pkt_ratio": directions.count(1) / count,
        "client_byte_ratio": sum(n for d, n in zip(directions, lengths) if d == 1) / sum(lengths),
        "dir_switch_ratio": sum(a != b for a, b in zip(directions, directions[1:])) / max(1, count - 1),
        "log1p_len_min": math.log1p(min(lengths)),
        "log1p_len_max": math.log1p(max(lengths)),
        "log1p_len_mean": math.log1p(sum(lengths) / count),
        "distinct_len_ratio": len(set(lengths)) / count,
        "small_pkt_64_ratio": sum(n <= 64 for n in lengths) / count,
        "small_pkt_128_ratio": sum(n <= 128 for n in lengths) / count,
        "mtu_pkt_1200_ratio": sum(n >= 1200 for n in lengths) / count,
        "is_udp_transport": float(proto == "udp"),
    })
    return result


def _bounds(tree: dict[str, list[Any]], known: dict[int, float]) -> tuple[float, float]:
    # Input is the fixed, byte-pinned model, never an arbitrary user tree.
    stack = [0]
    values: list[float] = []
    while stack:
        index = stack.pop()
        feature = tree["f"][index]
        if feature < 0:
            values.append(tree["v"][index])
        elif feature not in known:
            stack.extend((tree["l"][index], tree["r"][index]))
        else:
            side = "l" if known[feature] <= tree["t"][index] else "r"
            stack.append(tree[side][index])
    return min(values), max(values)


def classify_metadata(
    samples: tuple[tuple[int, int], ...], proto: str
) -> dict[str, str | float | bool] | None:
    """Use at most 32 admitted L4 lengths; never read or accept payload bytes."""
    if (proto not in {"tcp", "udp"} or not 6 <= len(samples) <= MAX_FLOW_SHAPE_PACKETS
            or any(type(d) is not int or d not in {-1, 1} or type(n) is not int
                   or not 1 <= n <= 65535 for d, n in samples)
            or len({d for d, _ in samples}) != 2):
        return None
    model = _model()
    if model is None:
        return None
    metadata = _features(samples, proto)
    known = {i: metadata[name] for i, name in enumerate(model["feature_names"]) if name in metadata}
    lower, upper = [], []
    for base, trees in zip(model["base_scores"], model["trees_by_class"], strict=True):
        bounds = [_bounds(tree, known) for tree in trees]
        lower.append(base + sum(lo for lo, _ in bounds))
        upper.append(base + sum(hi for _, hi in bounds))
    calibration = model["calibration"]
    temp = float(calibration["temperature"])
    benign = model["classes"].index("benign")
    for i, label in enumerate(model["classes"]):
        if i == benign or any(lower[i] <= hi for j, hi in enumerate(upper) if j != i):
            continue
        confidence = 1.0 / (1.0 + sum(math.exp((hi - lower[i]) / temp)
                                      for j, hi in enumerate(upper) if j != i))
        benign_upper = 1.0 / (1.0 + sum(math.exp((lo - upper[benign]) / temp)
                                        for j, lo in enumerate(lower) if j != benign))
        if (confidence >= calibration["class_thresholds"][label]
                and 1.0 - benign_upper >= calibration["non_benign_threshold"]):
            return {
                "predicted_shape": label,
                "confidence_lower_bound": confidence,
                "evidence_level": "heuristic_candidate",
                "closure_upgrade_allowed": False,
                "target_app_attribution_implied": False,
            }
    return None


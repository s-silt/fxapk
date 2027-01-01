"""Occurrence identity is provenance, not a claim of business relevance."""

from __future__ import annotations

import json
import logging
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field

from fxapk.core.integrity import sha256_canonical_json


@dataclass(frozen=True)
class DexStringRecord:
    value: str
    provenance: dict = field(default_factory=dict)
    locator: dict = field(default_factory=dict)


def occurrence_id(evidence: object) -> str | None:
    """Do not manufacture coordinates for old or unlocated observations."""
    def get(name: str, default: object = None) -> object:
        return evidence.get(name, default) if isinstance(evidence, Mapping) else getattr(
            evidence, name, default
        )

    locator = get("locator")
    provenance = get("provenance")
    if (
        not isinstance(locator, Mapping)
        or not locator
        or not isinstance(provenance, Mapping)
        or not provenance
    ):
        return None
    return "occ-v1-" + sha256_canonical_json({
        "source": get("source", ""),
        "location": get("location", ""),
        "provenance": provenance,
        "locator": locator,
        "observed_at": get("observed_at"),
    })


def _coordinates(row: dict, logger: logging.Logger) -> set[str]:
    refs = row.get("source_refs")
    if not isinstance(refs, list):
        return set()
    anchors = set()
    for ref in refs:
        if not isinstance(ref, dict) or not isinstance(ref.get("source"), str) or not ref["source"].strip():
            continue
        try:
            anchor = occurrence_id(ref)
        except (TypeError, ValueError) as exc:
            logger.debug("线索观测坐标无法核验，保留其他来源（%s）", type(exc).__name__)
            continue
        if anchor:
            anchors.add(anchor)
        if isinstance(ref.get("location"), str) and ref["location"].strip():
            anchors.add("location-" + sha256_canonical_json([ref["source"], ref["location"]]))
    return anchors


def _preferred(anchors: set[str]) -> tuple[str, ...]:
    precise = {a for a in anchors if a.startswith("occ-v1-")}
    return tuple(sorted(precise or anchors))


def lead_anchors(row: dict, logger: logging.Logger) -> tuple[str, ...]:
    return _preferred(_coordinates(row, logger))


def instance_anchors(leads: list[dict], logger: logging.Logger | None = None) -> dict[int, tuple[str, ...]]:
    """只给同键组计算各行独有的原始来源，空元组表示无法唯一定位。"""
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in leads:
        if isinstance(row.get("category"), str) and isinstance(row.get("value"), str):
            groups[row["category"], row["value"]].append(row)
    result = {}
    for group in groups.values():
        if len(group) < 2:
            continue
        coordinates = [_coordinates(row, logger or logging.getLogger(__name__)) for row in group]
        counts = Counter(anchor for anchors in coordinates for anchor in anchors)
        for row, anchors in zip(group, coordinates, strict=True):
            result[id(row)] = _preferred({a for a in anchors if counts[a] == 1})
    return result


def instance_ref(sample: object, category: str, value: str, anchors: tuple[str, ...]) -> str:
    if not anchors:
        raise ValueError("ambiguous_clue_ref")
    return sha256_canonical_json(["clue-instance-v1", sample, category, value, sorted(set(anchors))])


def evidence_identity(evidence: object) -> tuple[object, ...]:
    """Dedup exact observations only; neither weak nor strong copies overwrite facts."""
    def get(name: str, default: object = None) -> object:
        return evidence.get(name, default) if isinstance(evidence, Mapping) else getattr(evidence, name, default)

    scope = get("scope", "legacy_unspecified")
    return (
        get("source", ""), get("location", ""), get("snippet", ""),
        getattr(scope, "value", scope), get("observed_at"),
        json.dumps({
            "provenance": get("provenance", {}),
            "locator": get("locator", {}),
            "structure_status": get("structure_status", "unknown"),
            "reference_status": get("reference_status", "unknown"),
            "reachability": get("reachability", "unknown"),
            "suspicions": get("suspicions", []),
        }, sort_keys=True, ensure_ascii=True, separators=(",", ":")),
    )

"""Bounded structural cross-check of one offline provider-return path.

No reported flag is trusted and no provider identity, authenticity, or closure
can be established by this comparison. No case identifiers or targets are emitted.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

from fxapk.core.models import endpoint_value_matches_kind

_DIGEST = re.compile(r"[0-9a-f]{64}")
MAX_DEPTH = 16
MAX_HOPS = 64


@dataclass(frozen=True)
class ReturnPathReview:
    status: str
    matched_returns: int = 0


def _text(value: object) -> bool:
    return type(value) is str and 0 < len(value) <= 255 and value == value.strip()


def _digest(value: object) -> bool:
    return type(value) is str and len(value) == 64 and _DIGEST.fullmatch(value) is not None


def _target(kind: object, value: object) -> tuple[str, str] | None:
    if (
        type(kind) is str
        and kind in ("domain", "ip")
        and isinstance(value, str)
        and _text(value)
        and endpoint_value_matches_kind(value, kind)
    ):
        return kind, value
    return None


def review_return_path(
    records: object,
    *,
    case_id: str,
    sample_sha256: str,
    root_kind: str,
    root_value: str,
    source_and_report_pins: object,
) -> ReturnPathReview:
    """Compare an ordered path against independently supplied per-return digest pairs.

    Pins are {return_id: (source SHA-256, baseline report SHA-256)} from the
    caller, never discovered from the path. This tests equality, not authenticity.
    A later record must identify exactly one target on the preceding return.
    """
    unknown = ReturnPathReview("unavailable")
    root = _target(root_kind, root_value)
    if (
        type(records) is not list
        or not 1 <= len(records) <= MAX_DEPTH
        or type(source_and_report_pins) is not dict
        or len(source_and_report_pins) != len(records)
        or not _text(case_id)
        or not _digest(sample_sha256)
        or root is None
    ):
        return unknown
    seen: set[str] = set()
    parent_id: str | None = None
    previous: list[tuple[str, str]] = []
    previous_ids: list[str] = []
    for index, row in enumerate(records, 1):
        if type(row) is not dict:
            return unknown
        rid = row.get("return_id")
        if type(rid) is not str or not _text(rid) or rid in seen:
            return unknown
        seen.add(rid)
        pair = source_and_report_pins.get(rid)
        if (
            type(pair) is not tuple
            or len(pair) != 2
            or not all(_digest(v) for v in pair)
            or row.get("source_sha256") != pair[0]
            or row.get("report_sha256") != pair[1]
            or row.get("case_id") != case_id
            or row.get("sample_sha256") != sample_sha256
            or type(row.get("chain_hop_index")) is not int
            or row["chain_hop_index"] != index
            or "parent_return_id" not in row
            or row["parent_return_id"] != parent_id
        ):
            return unknown
        raw = row.get("parent_target")
        target = _target(raw.get("kind"), raw.get("value")) if type(raw) is dict else None
        if target is None or (target != root if index == 1 else previous.count(target) != 1):
            return unknown
        explicit_hop = row.get("parent_hop_id")
        if explicit_hop is not None and (
            index == 1
            or not _text(explicit_hop)
            or previous_ids.count(explicit_hop) != 1
            or previous[previous_ids.index(explicit_hop)] != target
        ):
            return unknown
        hops = row.get("hops")
        if type(hops) is not list or len(hops) > MAX_HOPS:
            return unknown
        previous = []
        previous_ids = []
        for hop in hops:
            if type(hop) is not dict:
                return unknown
            item = _target(hop.get("target_kind"), hop.get("target_value"))
            if item is None:
                return unknown
            hop_id = hop.get("hop_id")
            if hop_id is not None and not _text(hop_id):
                return unknown
            previous_ids.append(hop_id if isinstance(hop_id, str) else "")
            previous.append(item)
        parent_id = rid
    return ReturnPathReview("review_only", len(seen))

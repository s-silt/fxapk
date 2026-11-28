"""Internal coverage receipt lattice: typed stage receipts with a monotone worst-gap join.

Join keeps the worst observed gap; on equal non-zero rank the earlier (left) receipt wins,
so a known gap is never discarded by a later success. Rank-0 (success/unknown/malformed)
receipts carry no gap and are replaced by the later receipt. The join is idempotent and
associative; on the rank lattice it is commutative. ``reason`` and ``payload`` stay opaque.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping

INPUT_GAP_RANK: Mapping[str, int] = MappingProxyType({"partial": 1, "unavailable": 2})
STEP_GAP_RANK: Mapping[str, int] = MappingProxyType({"skipped": 1, "error": 2})


def gap_rank(status: object, ranks: Mapping[str, int]) -> int:
    """Unknown or non-string status ranks 0 (no known gap)."""
    return ranks.get(status, 0) if isinstance(status, str) else 0


@dataclass(frozen=True)
class StageReceipt:
    status: str | None
    rank: int
    reason: object = None
    payload: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    @classmethod
    def from_entry(cls, entry: object, ranks: Mapping[str, int]) -> "StageReceipt | None":
        """Malformed (non-mapping) entries yield None, treated as rank 0."""
        if not isinstance(entry, Mapping):
            return None
        status = entry.get("status")
        return cls(
            status=status if isinstance(status, str) else None,
            rank=gap_rank(status, ranks),
            reason=entry.get("reason"),
            payload=MappingProxyType(dict(entry)),
        )


def receipt_rank(receipt: StageReceipt | None) -> int:
    return receipt.rank if receipt is not None else 0


def join(prior: StageReceipt | None, current: StageReceipt | None) -> StageReceipt | None:
    """Worst-observed gap; prior wins ties among gaps; without a prior gap take current."""
    p = receipt_rank(prior)
    if p and p >= receipt_rank(current):
        return prior
    return current

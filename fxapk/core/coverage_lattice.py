"""Internal coverage receipt lattice: typed stage receipts with a monotone worst-gap join.

Join keeps the worst observed gap; on equal non-zero rank the earlier (left) receipt wins,
so a known gap is never discarded by a later success. Rank-0 (success/unknown/malformed)
receipts carry no gap and are replaced by the later receipt. The join is idempotent and
associative; on the rank lattice it is commutative. ``reason`` and ``payload`` stay opaque.

Source visibility uses the same monotone reduction: declarative gap/signal receipts are
joined onto ``unknown`` (unobserved) and can never be raised back to ``complete`` by a
later benign observation — a confirmed incomplete signal is never erased. Crucially,
"no signal at all" never counts as confirmed completeness: completeness requires an
explicit positive observation.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

INPUT_GAP_RANK: Mapping[str, int] = MappingProxyType({"partial": 1, "unavailable": 2})
STEP_GAP_RANK: Mapping[str, int] = MappingProxyType({"skipped": 1, "error": 2})

#: Visibility severity lattice shared by source visibility reduction.
#: Ordering is monotone worst-first: ``unknown`` (rank 0, unobserved — never mistaken
#: for confirmed completeness) sits below every confirmed state; ``complete`` (rank 1)
#: is a positive observation, not a default. On ties the earlier receipt wins.
VISIBILITY_GAP_RANK: Mapping[str, int] = MappingProxyType({
    "complete": 1,
    "partial": 2,
    "opaque": 3,
    "stub_only": 4,
    "unavailable": 5,
    "timeout": 6,
    "failed": 7,
})


@dataclass(frozen=True)
class DeclarativeVisibilityRule:
    """Single declarative source-visibility rule returning zero or more lattice receipts."""

    name: str
    evaluate: Callable[[Mapping[str, Any]], object]


def evaluate_visibility_rules(
    meta: Mapping[str, Any],
    rules: tuple[DeclarativeVisibilityRule, ...],
    *,
    ranks: Mapping[str, int] = VISIBILITY_GAP_RANK,
) -> StageReceipt | None:
    """Evaluate a declarative rule table against ``meta`` and reduce via monotone worst-gap join."""
    entries: list[Mapping[str, Any]] = []
    for rule in rules:
        produced = rule.evaluate(meta)
        if isinstance(produced, Mapping):
            entries.append(produced)
        elif isinstance(produced, (list, tuple)):
            entries.extend(item for item in produced if isinstance(item, Mapping))
    return join_receipts(entries, ranks)


@dataclass(frozen=True)
class OrderedVisibilityRule:
    """Precedence rule: returns ``None`` (no match), a ``{"note": str}`` context entry,
    or a terminal ``{"status": str, "why": [...]}`` entry (optionally with ``note``)."""

    name: str
    evaluate: Callable[[Mapping[str, Any]], Mapping[str, Any] | None]


def evaluate_ordered_rules(
    meta: Mapping[str, Any],
    rules: tuple[OrderedVisibilityRule, ...],
) -> tuple[Mapping[str, Any] | None, list[str]]:
    """First terminal entry wins; notes from earlier rules accumulate in order.

    Returns ``(None, notes)`` when no rule is terminal so callers keep their own
    unobserved default; absence of a signal is never promoted to a status here.
    """
    notes: list[str] = []
    for rule in rules:
        produced = rule.evaluate(meta)
        if not isinstance(produced, Mapping):
            continue
        note = produced.get("note")
        if isinstance(note, str) and note:
            notes.append(note)
        if isinstance(produced.get("status"), str):
            return produced, notes
    return None, notes


def join_receipts(
    entries: object,
    ranks: Mapping[str, int],
) -> StageReceipt | None:
    """Reduce an iterable of raw entries with the monotone worst-gap join.

    Non-mapping entries are malformed (rank 0); absent/empty input yields ``None``
    (unobserved). Reduction order only decides ties among equal-rank gaps, so callers
    may pass signals in their natural priority order.
    """
    acc: StageReceipt | None = None
    if not isinstance(entries, (list, tuple)):
        return None
    for entry in entries:
        acc = join(acc, StageReceipt.from_entry(entry, ranks))
    return acc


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

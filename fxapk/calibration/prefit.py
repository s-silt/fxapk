"""In-memory gates on binary feature vectors. No sample loading, fitting or confidence claim.

positives/lawful are the two arms of a frozen, independently labeled L1 challenge.
The L1 subset rule is a policy on monotone risk bits, *not* a proof that a model
with protective (negative-weight) features cannot distinguish the labeled cases.

Buckets are an exact census from the pre-fit population, not held-out evaluation.
A target mask names a required exact vector in this schema, not a wildcard. Select
targets under the recall contract before examining their negative counts. The cost
of licensing every such bucket is their combined benign mass over ALL benign rows,
not the composition within those buckets. This is a point floor, not a CP bound.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from heapq import nlargest

_MAX_FEATURES = 256
_MAX_L1 = 4096
_MAX_BUCKETS = 65536
_MAX_COUNT = (1 << 63) - 1
_TOP = 10
_PPM = 1_000_000


@dataclass(frozen=True)
class Bucket:
    """Full census counts for one exact binary vector, after projection to this schema."""

    mask: int
    benign: int
    positive: int


@dataclass(frozen=True)
class Conflict:
    # Zero-based positions in the supplied L1 arms, not sample identifiers.
    positive_index: int
    lawful_index: int
    positive_mask: int
    lawful_mask: int
    shared_risk_features: tuple[str, ...]
    additional_lawful_risk_features: tuple[str, ...]
    positive_nonrisk_features: tuple[str, ...]
    lawful_nonrisk_features: tuple[str, ...]
    positive_plane_mask: int | None
    remaining_plane_mask: int | None
    missing_plane_count: int | None


@dataclass(frozen=True)
class BucketProfile:
    mask: int
    features: tuple[str, ...]
    benign: int
    positive: int
    benign_ppm_floor: int


@dataclass(frozen=True)
class HeadProfile:
    head: str
    limit_ppm: int
    target_count: int
    missing_target_count: int
    unsupported_target_count: int
    covered_target_benign: int
    covered_target_positive: int
    covered_target_benign_ppm_floor: int
    top_buckets: tuple[BucketProfile, ...]


@dataclass(frozen=True)
class ProbeResult:
    reasons: tuple[str, ...]
    distinct_l1_conflict_pairs: int
    top_l1_conflicts: tuple[Conflict, ...]
    benign_total: int
    accounted_benign: int
    omitted_non_target_benign: int
    heads: tuple[HeadProfile, ...]

    @property
    def passed(self) -> bool:
        return not self.reasons

    def as_dict(self) -> dict[str, object]:
        return {"passed": self.passed, **asdict(self)}


def _check_int(value: int, upper: int, field: str) -> None:
    if type(value) is not int or not 0 <= value <= upper:
        raise ValueError(f"{field} must be an integer in [0, {upper}]")


def _check_rows(value: tuple[object, ...], cap: int, field: str) -> None:
    if type(value) is not tuple or len(value) > cap:
        raise ValueError(f"{field} must be a tuple of at most {cap} entries")


def _names(mask: int, features: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(name for index, name in enumerate(features) if mask & (1 << index))


def _first_indices(masks: tuple[int, ...]) -> dict[int, int]:
    indices: dict[int, int] = {}
    for index, mask in enumerate(masks):
        indices.setdefault(mask, index)
    return indices


def _plane_mask(mask: int, plane_bits: tuple[int, ...]) -> int:
    covered = 0
    while mask:
        low = mask & -mask
        covered |= plane_bits[low.bit_length() - 1]
        mask ^= low
    return covered


def _conflicts(
    features: tuple[str, ...],
    risks: int,
    positives: tuple[int, ...],
    lawful: tuple[int, ...],
    plane_bits: tuple[int, ...] | None,
    min_planes: int,
) -> tuple[int, tuple[Conflict, ...]]:
    # An inverted bitset per feature avoids building a positive x lawful pair matrix.
    pos_indices, neg_indices = _first_indices(positives), _first_indices(lawful)
    negs = sorted(neg_indices)
    declared_planes = _plane_mask(risks, plane_bits) if plane_bits is not None else None
    columns = [0] * len(features)
    for i, neg in enumerate(negs):
        bit = 1 << i
        remaining = neg & risks
        while remaining:
            low = remaining & -remaining
            columns[low.bit_length() - 1] |= bit
            remaining ^= low
    count = 0
    witnesses: list[Conflict] = []
    all_negs = (1 << len(negs)) - 1
    for pos in sorted(pos_indices):
        candidates = all_negs
        remaining = pos & risks
        while remaining and candidates:
            low = remaining & -remaining
            candidates &= columns[low.bit_length() - 1]
            remaining ^= low
        count += candidates.bit_count()
        if not candidates or len(witnesses) == _TOP:
            continue
        positive_planes = _plane_mask(pos & risks, plane_bits) if plane_bits is not None else None
        remaining_planes = (
            declared_planes & ~positive_planes
            if declared_planes is not None and positive_planes is not None
            else None
        )
        missing_planes = (
            max(0, min_planes - positive_planes.bit_count())
            if positive_planes is not None
            else None
        )
        while candidates and len(witnesses) < _TOP:
            low = candidates & -candidates
            neg = negs[low.bit_length() - 1]
            witnesses.append(
                Conflict(
                    pos_indices[pos],
                    neg_indices[neg],
                    pos,
                    neg,
                    _names(pos & risks, features),
                    _names(neg & risks & ~pos, features),
                    _names(pos & ~risks, features),
                    _names(neg & ~risks, features),
                    positive_planes,
                    remaining_planes,
                    missing_planes,
                )
            )
            candidates ^= low
    return count, tuple(witnesses)


def _head(
    name: str,
    targets: tuple[int, ...],
    census: dict[int, Bucket],
    features: tuple[str, ...],
    total: int,
    limit: int,
    reasons: list[str],
) -> HeadProfile:
    if not targets:
        reasons.append(f"{name}:missing_target_contract")
    if len(set(targets)) != len(targets):
        raise ValueError(f"{name}: duplicate target masks")
    present = [census[key] for key in targets if key in census]
    missing = len(targets) - len(present)
    if missing:
        reasons.append(f"{name}:missing_target_buckets")
    unsupported = sum(row.positive == 0 for row in present)
    if unsupported:
        reasons.append(f"{name}:target_without_positive_support")
    benign = sum(row.benign for row in present)
    positive = sum(row.positive for row in present)
    # Round only for display; even a fractional ppm above budget blocks.
    if benign * _PPM > total * limit:
        reasons.append(f"{name}:target_union_over_budget")
    top = tuple(
        BucketProfile(
            row.mask,
            _names(row.mask, features),
            row.benign,
            row.positive,
            row.benign * _PPM // total,
        )
        for row in nlargest(_TOP, present, key=lambda r: (r.benign, r.positive, -r.mask))
    )
    return HeadProfile(
        name,
        limit,
        len(targets),
        missing,
        unsupported,
        benign,
        positive,
        benign * _PPM // total,
        top,
    )


def run_prefit_separability_probe(
    *,
    feature_names: tuple[str, ...],
    risk_mask: int,
    positives: tuple[int, ...],
    lawful: tuple[int, ...],
    buckets: tuple[Bucket, ...],
    primary_targets: tuple[int, ...],
    review_targets: tuple[int, ...],
    benign_total: int,
    primary_limit_ppm: int = 350,
    review_limit_ppm: int = 3500,
    other_benign: int | None = None,
    feature_plane_bits: tuple[int, ...] | None = None,
    min_planes: int = 2,
) -> ProbeResult:
    """Inspect preaggregated in-memory inputs; malformed values raise ValueError.

    For a partial census, supply the separately counted number of benign rows in
    omitted NON-TARGET exact vectors as other_benign. Both counts must come from
    the same complete sweep. Computing it as total minus an incomplete sample is
    invalid. No unreported positive count is inferred. Every required target must
    be explicit and positively supported. Caller authenticates census provenance.

    Optional feature_plane_bits bind risk features to declared planes in schema
    order. Zero means unassigned; nonzero entries must be single bits, and any
    number of features can cover the same plane only once. Missing plane fields
    are diagnostic only: they report the positive's unmet quorum and declared
    planes still absent. If no mapping was supplied, both statuses stay unknown.
    """
    _check_rows(feature_names, _MAX_FEATURES, "feature_names")
    if (
        not feature_names
        or any(type(s) is not str or not s or len(s) > 128 or s != s.strip() for s in feature_names)
        or len(set(feature_names)) != len(feature_names)
    ):
        raise ValueError("feature_names must be nonempty and distinct")
    full_mask = (1 << len(feature_names)) - 1
    _check_int(risk_mask, full_mask, "risk_mask")
    if not risk_mask:
        raise ValueError("risk_mask must declare at least one monotone risk feature")
    _check_int(min_planes, _MAX_FEATURES, "min_planes")
    if feature_plane_bits is not None:
        _check_rows(feature_plane_bits, _MAX_FEATURES, "feature_plane_bits")
        if len(feature_plane_bits) != len(feature_names):
            raise ValueError("feature_plane_bits must contain one entry per feature")
        for i, plane_bit in enumerate(feature_plane_bits):
            _check_int(plane_bit, (1 << _MAX_FEATURES) - 1, "feature_plane_bits")
            if plane_bit and (plane_bit & (plane_bit - 1) or not risk_mask & (1 << i)):
                raise ValueError("plane bindings must be single bits on monotone risk features")
    _check_int(benign_total, _MAX_COUNT, "benign_total")
    if not benign_total:
        raise ValueError("benign_total must be positive")
    _check_int(primary_limit_ppm, _PPM, "primary_limit_ppm")
    _check_int(review_limit_ppm, _PPM, "review_limit_ppm")
    for masks, cap, name in (
        (positives, _MAX_L1, "positives"),
        (lawful, _MAX_L1, "lawful"),
        (primary_targets, _MAX_BUCKETS, "primary_targets"),
        (review_targets, _MAX_BUCKETS, "review_targets"),
    ):
        _check_rows(masks, cap, name)
        for mask in masks:
            _check_int(mask, full_mask, name)
    _check_rows(buckets, _MAX_BUCKETS, "buckets")
    census: dict[int, Bucket] = {}
    for row in buckets:
        if type(row) is not Bucket:
            raise ValueError("buckets must contain Bucket entries")
        _check_int(row.mask, full_mask, "bucket.mask")
        _check_int(row.benign, _MAX_COUNT, "bucket.benign")
        _check_int(row.positive, _MAX_COUNT, "bucket.positive")
        if row.mask in census:
            raise ValueError("duplicate census mask")
        census[row.mask] = row
    omitted = 0 if other_benign is None else other_benign
    _check_int(omitted, _MAX_COUNT, "other_benign")
    accounted = sum(row.benign for row in census.values()) + omitted
    if accounted != benign_total:
        raise ValueError("incomplete census: accounted benign != benign_total")
    reasons: list[str] = []
    if not positives or not lawful:
        reasons.append("l1:missing_labeled_arm")
    count, witnesses = _conflicts(
        feature_names, risk_mask, positives, lawful, feature_plane_bits, min_planes
    )
    if count:
        reasons.append("l1:risk_subset_conflicts")
    heads = tuple(
        _head(name, targets, census, feature_names, benign_total, limit, reasons)
        for name, targets, limit in (
            ("primary", primary_targets, primary_limit_ppm),
            ("review", review_targets, review_limit_ppm),
        )
    )
    return ProbeResult(tuple(reasons), count, witnesses, benign_total, accounted, omitted, heads)


# Preserve callers of the original programmatic API.
probe_separability = run_prefit_separability_probe

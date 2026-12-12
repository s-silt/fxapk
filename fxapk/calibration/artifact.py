"""Portable dual-head fixed-point artifact. This module does not read evidence.

A plane bit represents a caller-verified feature, not an assertion about the
origin of an APK, page or report. Both heads are advisory; neither emits leads.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any, NoReturn

from fxapk.core.recognition_codec import canonical_json_v1, parse_json_v1

INT64_MAX = 2**63 - 1
MAX_SAFE_SCORE_ABS = INT64_MAX // 4
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024
# Optional schema 2.0 applicability declaration, covered by the artifact hash.
# This is not a feature, a claim of trusted provenance or a benign prediction.
# Host integrations must verify applicability outside both scoring heads.
OFFICIAL_STORE_OR_TRUSTED_SIGNER = "official_store_or_trusted_signer"
_SCOPE_FIELDS = frozenset({"scope_policy"})
SURFACES = frozenset(("web_landing", "apk_ondevice_lite", "apk_forensic_full"))
_NAMESPACE = re.compile(
    r"(?:(?:shared\.(?:net|pay|ui|brand))|web\.dropper|apk\.(?:cap|dex))_[a-z0-9]+(?:_[a-z0-9]+)*"
)
_TOP = {
    "schema_version",
    "model_version",
    "surface_profile",
    "scale",
    "classes",
    "benign_class",
    "undetermined_class",
    "investigations",
    "feature_specs",
    "heads",
}
_SPEC = {"id", "name", "plane_bit", "monotone_sign", "surfaces", "cost_tier"}
_HEAD = {
    "required_distinct_planes",
    "repack_guard_enabled",
    "repack_suspected_feature_id",
    "guard_unlock_feature_ids",
    "bias_bp",
    "weights_bp",
    "interactions_bp",
    "min_benign_margin_bp",
    "min_score_threshold_bp",
    "min_runner_up_margin_bp",
}
_VECTOR = {
    "active_feature_ids",
    "expected_primary_type",
    "expected_primary_score_bp",
    "expected_primary_margin_bp",
    "expected_review_type",
    "expected_review_margin_bp",
}


class CalibratedModelError(ValueError):
    """Stable short reason; no evidence bytes or labels in error messages."""


def _raise_opaque(reason: str) -> NoReturn:
    try:
        raise CalibratedModelError(reason) from None
    except CalibratedModelError as error:
        # An active exception can still become __context__ even with "from None".
        # A bare re-raise preserves the cleared chain without attaching it again.
        error.__context__ = None
        error.__cause__ = None
        raise


def _check(condition: bool, reason: str) -> None:
    if not condition:
        _raise_opaque(reason)


def _keys(value: Any, required: set[str], optional: frozenset[str] = frozenset()) -> dict[str, Any]:
    _check(
        isinstance(value, dict) and required <= set(value) <= required | optional, "invalid_fields"
    )
    return value


def _list(value: Any, minimum: int, maximum: int) -> list[Any]:
    _check(isinstance(value, list) and minimum <= len(value) <= maximum, "invalid_list")
    return value


def _integer(value: Any, low: int = -INT64_MAX - 1, high: int = INT64_MAX) -> int:
    _check(type(value) is int and low <= value <= high, "invalid_integer")
    return value


def _text(value: Any) -> str:
    _check(
        isinstance(value, str) and 0 < len(value) <= 256 and value == value.strip(), "invalid_name"
    )
    return value


def _ints(value: Any, size: int) -> tuple[int, ...]:
    return tuple(_integer(v) for v in _list(value, size, size))


def _ids(value: Any, size: int) -> tuple[int, ...]:
    ids = tuple(_integer(v, 0, size - 1) for v in _list(value, 0, size))
    _check(len(set(ids)) == len(ids), "duplicate_feature_id")
    return ids


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(v) for v in value)
    return value


@dataclass(frozen=True, slots=True)
class FeatureSpec:
    id: int
    name: str
    plane_bit: int
    monotone_sign: int
    surfaces: tuple[str, ...]
    cost_tier: str

    def available(self, profile: str) -> bool:
        return profile == "unified" or (
            profile in self.surfaces
            and not (profile == "apk_ondevice_lite" and self.cost_tier != "fast_ms")
        )


@dataclass(frozen=True, slots=True)
class InteractionSpec:
    i: int
    j: int
    delta_bp: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class HeadSpec:
    required_distinct_planes: int
    repack_guard_enabled: bool
    repack_suspected_feature_id: int | None
    guard_unlock_feature_ids: tuple[int, ...]
    bias_bp: tuple[int, ...]
    weights_bp: tuple[tuple[int, ...], ...]
    interactions_bp: tuple[InteractionSpec, ...]
    min_benign_margin_bp: tuple[int, ...]
    min_score_threshold_bp: tuple[int, ...]
    min_runner_up_margin_bp: int
    advisory_only: bool = True
    produce_investigation_lead: bool = False


@dataclass(frozen=True, slots=True)
class UnifiedArtifact:
    model_version: str
    surface_profile: str
    classes: tuple[str, ...]
    benign_class: str
    undetermined_class: str
    investigations: Mapping[str, Any]
    feature_specs: tuple[FeatureSpec, ...]
    primary: HeadSpec
    review: HeadSpec
    available_ids: frozenset[int]
    artifact_sha256: str = ""
    schema_version: str = "2.0"
    scale: int = 10000
    scope_policy: str | None = None


class FirstGate(StrEnum):
    """Fixed aggregate diagnostic codes, not explanations or per-sample scores."""

    ZERO_ACTIVE_RISK_FEATURES = "zero_active_risk_features"
    PLANE_COUNT_BLOCKED = "plane_count_blocked"
    REPACK_GUARD_BLOCKED = "repack_guard_blocked"
    BELOW_BENIGN_MARGIN = "below_benign_margin"
    BELOW_MIN_SCORE = "below_min_score"
    RUNNER_UP_MARGIN_BLOCKED = "runner_up_margin_blocked"
    UNBOUND_CLASS_CANDIDATE = "unbound_class_candidate"
    CANDIDATE = "candidate"


_FIRST_GATE_BY_REASON = MappingProxyType({
    "insufficient_planes": FirstGate.PLANE_COUNT_BLOCKED,
    "repack_guard": FirstGate.REPACK_GUARD_BLOCKED,
    "benign_margin": FirstGate.BELOW_BENIGN_MARGIN,
    "score_threshold": FirstGate.BELOW_MIN_SCORE,
    "runner_up_margin": FirstGate.RUNNER_UP_MARGIN_BLOCKED,
    "candidate": FirstGate.CANDIDATE,
})


@dataclass(frozen=True, slots=True)
class HeadResult:
    type: str
    score_bp: int
    margin_bp: int
    reason: str
    plane_mask: int
    advisory_only: bool = True
    produce_investigation_lead: bool = False
    diagnostic_gate: FirstGate | None = dataclass_field(
        default=None, repr=False, compare=False, kw_only=True
    )

    @property
    def first_gate(self) -> FirstGate:
        """Name the first rejection, including upstream suppression, or successful candidate."""
        if self.diagnostic_gate is not None:
            return self.diagnostic_gate
        try:
            return _FIRST_GATE_BY_REASON[self.reason]
        except KeyError:
            raise CalibratedModelError("unknown_gate_result") from None


def available_feature_ids(model: UnifiedArtifact) -> frozenset[int]:
    return model.available_ids


def _feature(entry: Any, index: int) -> FeatureSpec:
    row = _keys(entry, _SPEC)
    _check(_integer(row["id"]) == index, "non_contiguous_ids")
    name = _text(row["name"])
    _check(_NAMESPACE.fullmatch(name) is not None, "invalid_feature_namespace")
    plane = _integer(row["plane_bit"])
    sign = _integer(row["monotone_sign"], -1, 1)
    _check(plane in {0, 1, 2, 4, 8} and (sign > 0 or plane == 0), "invalid_plane")
    surfaces = tuple(_text(s) for s in _list(row["surfaces"], 1, len(SURFACES)))
    _check(set(surfaces) <= SURFACES and len(set(surfaces)) == len(surfaces), "invalid_surfaces")
    cost = _text(row["cost_tier"])
    _check(cost in {"fast_ms", "deep_static"}, "invalid_cost_tier")
    # Namespace-specific features cannot be re-exported onto the other platform.
    _check(not name.startswith("apk.") or "web_landing" not in surfaces, "invalid_surfaces")
    _check(not name.startswith("web.") or set(surfaces) == {"web_landing"}, "invalid_surfaces")
    return FeatureSpec(index, name, plane, sign, surfaces, cost)


def _head(
    entry: Any, name: str, features: tuple[FeatureSpec, ...], c: int, available: frozenset[int]
) -> HeadSpec:
    row = _keys(entry, _HEAD, frozenset({"advisory_only", "produce_investigation_lead"}))
    _check(
        row.get("advisory_only", True) is True
        and row.get("produce_investigation_lead", False) is False,
        "not_advisory",
    )
    d = len(features)
    planes = _integer(row["required_distinct_planes"], 2 if name == "primary" else 1, 4)
    enabled = row["repack_guard_enabled"]
    _check(type(enabled) is bool, "invalid_guard")
    suspect = row["repack_suspected_feature_id"]
    if suspect is not None:
        suspect = _integer(suspect, 0, d - 1)
        _check(suspect in available, "surface_guard")
    unlock = _ids(row["guard_unlock_feature_ids"], d)
    _check(not enabled or suspect is not None, "invalid_guard")
    _check(
        all(i in available and i != suspect and features[i].monotone_sign == 1 for i in unlock),
        "invalid_guard_unlock",
    )
    bias = _ints(row["bias_bp"], c)
    weights = tuple(_ints(items, d) for items in _list(row["weights_bp"], c, c))
    _check(
        not any(w for ws in weights for i, w in enumerate(ws) if i not in available),
        "surface_weight",
    )
    interactions: list[InteractionSpec] = []
    previous = (-1, -1)
    for raw in _list(row["interactions_bp"], 0, 256):
        it = _keys(raw, {"i", "j", "delta_bp"})
        i = _integer(it["i"], 0, d - 1)
        j = _integer(it["j"], i + 1, d - 1)
        _check((i, j) > previous, "interaction_order")
        previous = (i, j)
        delta = _ints(it["delta_bp"], c)
        _check((i in available and j in available) or not any(delta), "surface_interaction")
        interactions.append(InteractionSpec(i, j, delta))
    for idx in range(c):
        bound = (
            abs(bias[idx])
            + sum(map(abs, weights[idx]))
            + sum(abs(it.delta_bp[idx]) for it in interactions)
        )
        _check(bound <= MAX_SAFE_SCORE_ABS, "int64_bound")
    min_benign = _ints(row["min_benign_margin_bp"], c)
    min_score = _ints(row["min_score_threshold_bp"], c)
    min_runner_up = _integer(row["min_runner_up_margin_bp"], 0)
    if min_runner_up == 0 and c > 2:
        _check(
            all(min_score[i] <= min_score[i + 1] for i in range(1, c - 1))
            and all(min_benign[i] <= min_benign[i + 1] for i in range(1, c - 1)),
            "invalid_tie_thresholds",
        )
    return HeadSpec(
        planes,
        enabled,
        suspect,
        unlock,
        bias,
        weights,
        tuple(interactions),
        min_benign,
        min_score,
        min_runner_up,
    )


def _compile(fields: Any, digest: str = "") -> UnifiedArtifact:
    row = _keys(fields, _TOP, _SCOPE_FIELDS | {"parity_test_vectors"})
    if "scope_policy" in row:
        _check(row["scope_policy"] == OFFICIAL_STORE_OR_TRUSTED_SIGNER, "invalid_scope_policy")
    _check(row["schema_version"] == "2.0" and _integer(row["scale"]) == 10000, "schema_or_scale")
    profile = _text(row["surface_profile"])
    _check(profile == "unified" or profile in SURFACES, "unknown_surface")
    classes = tuple(_text(n) for n in _list(row["classes"], 2, 128))
    benign = _text(row["benign_class"])
    abstain = _text(row["undetermined_class"])
    _check(
        benign == classes[0] and len(set(classes)) == len(classes) and abstain not in classes,
        "invalid_classes",
    )
    inv = row["investigations"]
    _check(isinstance(inv, dict) and set(inv) <= set(classes[1:]), "invalid_investigations")
    specs = tuple(_feature(s, i) for i, s in enumerate(_list(row["feature_specs"], 1, 2048)))
    _check(len({s.name for s in specs}) == len(specs), "duplicate_feature_name")
    available = frozenset(s.id for s in specs if s.available(profile))
    heads = _keys(row["heads"], {"primary", "review"})
    return UnifiedArtifact(
        _text(row["model_version"]),
        profile,
        classes,
        benign,
        abstain,
        _freeze(inv),
        specs,
        _head(heads["primary"], "primary", specs, len(classes), available),
        _head(heads["review"], "review", specs, len(classes), available),
        available,
        digest,
        scope_policy=row.get("scope_policy"),
    )


def _canonical(value: object) -> bytes:
    try:
        return canonical_json_v1(value)
    except (ValueError, TypeError, RecursionError):
        _raise_opaque("invalid_canonical_json")


def parse_unsigned_artifact(mapping: dict[str, Any]) -> UnifiedArtifact:
    """Compile in-memory exporter state only. This is not a verified model file."""
    _check(len(_canonical(mapping)) <= MAX_ARTIFACT_BYTES, "artifact_size")
    return _compile(mapping)


def _active(model: UnifiedArtifact, ids: Iterable[int]) -> frozenset[int]:
    _check(not isinstance(ids, (str, bytes, bytearray, Mapping)), "invalid_active_feature_ids")
    try:
        iterator = iter(ids)
    except TypeError as exc:
        raise CalibratedModelError("invalid_active_feature_ids") from exc
    values: set[int] = set()
    for i in iterator:
        _check(
            type(i) is int and i in model.available_ids and i not in values,
            "invalid_active_feature_ids",
        )
        values.add(i)
    return frozenset(values)


def _evaluate(model: UnifiedArtifact, head: HeadSpec, active: frozenset[int]) -> HeadResult:
    plane = 0
    for k in active:
        plane |= model.feature_specs[k].plane_bit
    if plane.bit_count() < head.required_distinct_planes:
        gate = (
            None if any(model.feature_specs[k].monotone_sign > 0 for k in active)
            else FirstGate.ZERO_ACTIVE_RISK_FEATURES
        )
        return HeadResult(
            model.undetermined_class, 0, 0, "insufficient_planes", plane, diagnostic_gate=gate
        )
    scores = [
        b + sum(w[k] for k in active) for b, w in zip(head.bias_bp, head.weights_bp, strict=True)
    ]
    for it in head.interactions_bp:
        if it.i in active and it.j in active:
            for c, delta in enumerate(it.delta_bp):
                scores[c] += delta
    # Stable risk-class ranking; benign has its own independent margin test.
    ranked = sorted(range(1, len(scores)), key=lambda c: (-scores[c], c))
    best = ranked[0]
    second = ranked[1] if len(ranked) > 1 else 0
    score_bp = scores[best]
    margin_bp = score_bp - scores[0]
    if (
        head.repack_guard_enabled
        and head.repack_suspected_feature_id in active
        and not active.intersection(head.guard_unlock_feature_ids)
    ):
        reason = "repack_guard"
    elif margin_bp < head.min_benign_margin_bp[best]:
        reason = "benign_margin"
    elif score_bp < head.min_score_threshold_bp[best]:
        reason = "score_threshold"
    elif score_bp - scores[second] < head.min_runner_up_margin_bp:
        reason = "runner_up_margin"
    else:
        return HeadResult(model.classes[best], score_bp, margin_bp, "candidate", plane)
    return HeadResult(model.undetermined_class, score_bp, margin_bp, reason, plane)


def score_head(
    model: UnifiedArtifact, head_name: str, active_feature_ids: Iterable[int]
) -> HeadResult:
    _check(head_name in ("primary", "review"), "unknown_head")
    return _evaluate(
        model,
        model.primary if head_name == "primary" else model.review,
        _active(model, active_feature_ids),
    )


def score(
    model: UnifiedArtifact, active_feature_ids: Iterable[int]
) -> tuple[HeadResult, HeadResult]:
    active = _active(model, active_feature_ids)
    return _evaluate(model, model.primary, active), _evaluate(model, model.review, active)


def parity_vector(model: UnifiedArtifact, active_feature_ids: Iterable[int]) -> dict[str, Any]:
    ids = sorted(_active(model, active_feature_ids))
    p, r = score(model, ids)
    return dict(
        active_feature_ids=ids,
        expected_primary_type=p.type,
        expected_primary_score_bp=p.score_bp,
        expected_primary_margin_bp=p.margin_bp,
        expected_review_type=r.type,
        expected_review_margin_bp=r.margin_bp,
    )


def _verify_vectors(model: UnifiedArtifact, vectors: Any) -> None:
    for raw in _list(vectors, 16, 64):
        v = _keys(raw, _VECTOR)
        ids = _ids(v["active_feature_ids"], len(model.feature_specs))
        _check(tuple(sorted(ids)) == ids, "invalid_parity_id_order")
        for field in (
            "expected_primary_score_bp",
            "expected_primary_margin_bp",
            "expected_review_margin_bp",
        ):
            _integer(v[field])  # bool/ints do not compare strictly in Python.
        _check(parity_vector(model, ids) == raw, "parity_vector_mismatch")


def _read_artifact_file(path: Path) -> bytes:
    try:
        with path.open("rb") as stream:
            return stream.read(MAX_ARTIFACT_BYTES + 1)
    except (OSError, ValueError):
        _raise_opaque("model_file_unreadable")


def _parse_artifact_json(raw: bytes) -> object:
    try:
        return parse_json_v1(raw.decode("utf-8", "strict"))
    except (ValueError, TypeError, RecursionError):
        _raise_opaque("invalid_canonical_json")


def load_calibrated_weights(source: bytes | Path) -> UnifiedArtifact:
    """Authenticate canonical bytes and replay *all* engine parity tests before returning.

    A digest ensures integrity, not producer authenticity. Staged loading and
    serialization are deliberately kept separate from this production entry.
    """
    raw = _read_artifact_file(source) if isinstance(source, Path) else source
    _check(type(raw) is bytes and 0 < len(raw) <= MAX_ARTIFACT_BYTES, "artifact_size")
    parsed = _parse_artifact_json(raw)
    _check(_canonical(parsed) == raw, "noncanonical_bytes")
    data = _keys(parsed, _TOP | {"parity_test_vectors", "artifact_sha256"}, _SCOPE_FIELDS)
    digest = data.pop("artifact_sha256")
    _check(
        isinstance(digest, str)
        and bool(re.fullmatch("[0-9a-f]{64}", digest))
        and hmac.compare_digest(digest, hashlib.sha256(_canonical(data)).hexdigest()),
        "artifact_hash_mismatch",
    )
    model = _compile(data, digest)
    _verify_vectors(model, data["parity_test_vectors"])
    return model


def seal_artifact(unsigned: dict[str, Any]) -> bytes:
    """Canonicalize and hash an unsigned exporter artifact, then verify the emitted bytes."""
    _check("artifact_sha256" not in unsigned, "already_sealed")
    digest = hashlib.sha256(_canonical(unsigned)).hexdigest()
    raw = _canonical({**unsigned, "artifact_sha256": digest})
    load_calibrated_weights(raw)
    return raw

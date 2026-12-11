"""Synthetic frozen numerical examples for the generic (non-APK) 2.0 wire format."""

from __future__ import annotations

import hashlib
import io
import traceback
from pathlib import Path
from typing import Any

import pytest

from fxapk.calibration.artifact import (
    MAX_SAFE_SCORE_ABS,
    CalibratedModelError,
    FirstGate,
    available_feature_ids,
    load_calibrated_weights,
    parity_vector,
    parse_unsigned_artifact,
    score,
    score_head,
    seal_artifact,
)
from fxapk.core.recognition_codec import canonical_json_v1, parse_json_v1


def _unsigned() -> dict[str, Any]:
    surfaces = ["web_landing", "apk_ondevice_lite", "apk_forensic_full"]
    features = [
        dict(id=i, name=name, plane_bit=p, monotone_sign=s, surfaces=surfaces, cost_tier="fast_ms")
        for i, (name, p, s) in enumerate(
            (
                ("shared.net_one", 2, 1),
                ("shared.ui_two", 4, 1),
                ("shared.pay_host", 0, -1),
                ("shared.brand_suspect", 0, 0),
            )
        )
    ]

    def head(primary: bool) -> dict[str, Any]:
        return dict(
            advisory_only=True,
            produce_investigation_lead=False,
            required_distinct_planes=2 if primary else 1,
            repack_guard_enabled=True,
            repack_suspected_feature_id=3,
            guard_unlock_feature_ids=[1],
            bias_bp=[0, -1, 0],
            weights_bp=[[1, 0, 0, 0], [8, 5, -30, 0], [1, 7, -10, 0]],
            interactions_bp=[dict(i=0, j=1, delta_bp=[1, 3 if primary else 0, -1])],
            min_benign_margin_bp=[0, 4, 4],
            min_score_threshold_bp=[0, 3, 3],
            min_runner_up_margin_bp=1,
        )

    result = dict(
        schema_version="2.0",
        model_version="gold",
        surface_profile="unified",
        scale=10000,
        classes=["ok", "one", "two"],
        benign_class="ok",
        undetermined_class="?",
        investigations={},
        feature_specs=features,
        heads=dict(primary=head(True), review=head(False)),
    )
    # Fixed expected values, independent of the implementation generating export vectors.
    vectors = []
    for mask in range(16):
        a, b, host, guard = (bool(mask & (1 << i)) for i in range(4))
        p = ("?", 0, 0)
        if a and b:
            p = ("?", -3, -5) if host else ("one", 15, 13)
        if not (a or b):
            r = ("?", 0)
        elif a and b:
            r = ("?", -5) if host else ("one", 10)
        elif a:
            r = ("?", -10) if host else ("?" if guard else "one", 6)
        else:
            r = ("?", -3) if host else ("two", 7)
        vectors.append(
            dict(
                active_feature_ids=[i for i in range(4) if mask & (1 << i)],
                expected_primary_type=p[0],
                expected_primary_score_bp=p[1],
                expected_primary_margin_bp=p[2],
                expected_review_type=r[0],
                expected_review_margin_bp=r[1],
            )
        )
    return {**result, "parity_test_vectors": vectors}


def test_gold_roundtrip_and_read_only(tmp_path: Path) -> None:
    unsigned = _unsigned()
    data = seal_artifact(unsigned)
    file = tmp_path / "candidate.json"
    file.write_bytes(data)
    model = load_calibrated_weights(file)
    assert model == load_calibrated_weights(data)
    assert model.artifact_sha256 == hashlib.sha256(canonical_json_v1(unsigned)).hexdigest()
    assert canonical_json_v1(parse_json_v1(data.decode())) == data
    assert model.available_ids == available_feature_ids(model) == frozenset(range(4))
    assert not model.primary.produce_investigation_lead
    for vector in unsigned["parity_test_vectors"]:
        assert parity_vector(model, vector["active_feature_ids"]) == vector
    assert "artifact_sha256" not in unsigned
    with pytest.raises(TypeError):
        model.investigations["one"] = "mutate"  # type: ignore[index]


def _assert_opaque_error(error: CalibratedModelError, reason: str, marker: str) -> None:
    assert error.args == (reason,)
    assert marker not in "".join(traceback.format_exception(error))
    assert error.__cause__ is None
    assert error.__context__ is None


def test_missing_model_path_is_not_chained(tmp_path: Path) -> None:
    marker = "inert-model-location-marker"
    with pytest.raises(CalibratedModelError) as caught:
        load_calibrated_weights(tmp_path / marker)
    _assert_opaque_error(caught.value, "model_file_unreadable", marker)


def test_failed_read_closes_handle_without_chaining(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = "inert-read-error-marker"

    class FailingStream(io.BytesIO):
        def read(self, size: int = -1, /) -> bytes:
            raise OSError(marker)

    stream = FailingStream()
    monkeypatch.setattr(Path, "open", lambda *_args, **_kwargs: stream)
    with pytest.raises(CalibratedModelError) as caught:
        load_calibrated_weights(tmp_path / "model.json")
    assert stream.closed
    _assert_opaque_error(caught.value, "model_file_unreadable", marker)


@pytest.mark.parametrize("suffix", (b"!", b"\xff"), ids=("json", "utf8"))
def test_malformed_wire_bytes_are_not_chained(suffix: bytes) -> None:
    marker = "inert-wire-content-marker"
    invalid = b'{"label":"' + marker.encode("ascii") + b'"}' + suffix
    with pytest.raises(CalibratedModelError) as caught:
        load_calibrated_weights(invalid)
    _assert_opaque_error(caught.value, "invalid_canonical_json", marker)


@pytest.mark.parametrize("operation", ("parse", "seal"))
def test_invalid_exporter_value_is_not_chained(operation: str) -> None:
    marker = "inert-exporter-value-marker"
    enter = parse_unsigned_artifact if operation == "parse" else seal_artifact
    with pytest.raises(CalibratedModelError) as caught:
        enter({"model_version": marker + "\x00"})
    _assert_opaque_error(caught.value, "invalid_canonical_json", marker)


@pytest.mark.parametrize(
    ("operation", "reason"),
    (
        ("path", "model_file_unreadable"),
        ("wire", "invalid_canonical_json"),
        ("parse", "invalid_canonical_json"),
        ("seal", "invalid_canonical_json"),
        ("schema", "invalid_fields"),
    ),
)
def test_fixed_artifact_error_does_not_chain_active_caller_error(
    operation: str, reason: str, tmp_path: Path
) -> None:
    marker = "inert-active-caller-error-marker"
    invalid = {"model_version": "\x00"}
    failed = {
        "path": lambda: load_calibrated_weights(tmp_path / "absent-model"),
        "wire": lambda: load_calibrated_weights(b"{"),
        "parse": lambda: parse_unsigned_artifact(invalid),
        "seal": lambda: seal_artifact(invalid),
        "schema": lambda: load_calibrated_weights(b"{}"),
    }
    with pytest.raises(CalibratedModelError) as caught:
        try:
            raise FileNotFoundError(marker)
        except FileNotFoundError:
            failed[operation]()
    _assert_opaque_error(caught.value, reason, marker)


@pytest.mark.parametrize(
    "field",
    [
        "expected_primary_score_bp",
        "expected_primary_margin_bp",
        "expected_review_margin_bp",
        "expected_primary_type",
        "expected_review_type",
    ],
)
def test_resigned_one_bp_or_one_label_rejected_even_on_last_vector(field: str) -> None:
    artifact = _unsigned()
    v = artifact["parity_test_vectors"][-1]
    v[field] = "broken" if field.endswith("_type") else v[field] + 1
    with pytest.raises(CalibratedModelError, match="^parity_vector_mismatch$"):
        seal_artifact(artifact)


def test_reject_uncanonical_bytes_tamper_and_duplicate_keys() -> None:
    wire = seal_artifact(_unsigned())
    for changed in (
        wire + b"\n",
        b"\xef\xbb\xbf" + wire,
        wire.replace(b'"scale":10000', b'"scale":10000,"scale":10000'),
    ):
        with pytest.raises(CalibratedModelError):
            load_calibrated_weights(changed)
    with pytest.raises(CalibratedModelError, match="artifact_hash_mismatch"):
        load_calibrated_weights(wire.replace(b'"model_version":"gold"', b'"model_version":"cold"'))


@pytest.mark.parametrize(
    "mutant",
    [
        "id_order",
        "duplicate_name",
        "namespace",
        "multi_plane",
        "protect_plane",
        "context_plane",
        "non_string",
        "wrong_scale",
        "surface_namespace",
        "wrong_shapes",
        "bool_weight",
        "int64_over",
        "delta_over",
        "reversed_pair",
        "duplicated_pair",
        "big_list",
        "peer_guard",
        "wide_plane",
        "thin_plane",
        "forged_lead",
        "guard_self",
        "float",
        "missing_parity",
        "too_few",
        "wrong_benign",
        "overlap_unknown",
        "nonsorted_ids",
        "duplicate_ids",
        "boolean_score",
    ],
)
def test_closed_model_validation(mutant: str) -> None:
    a = _unsigned()
    specs = a["feature_specs"]
    p = a["heads"]["primary"]
    v = a["parity_test_vectors"][0]
    if mutant == "id_order":
        specs[0]["id"] = 1
    elif mutant == "duplicate_name":
        specs[0]["name"] = specs[1]["name"]
    elif mutant == "namespace":
        specs[0]["name"] = "report.net_a"
    elif mutant == "multi_plane":
        specs[0]["plane_bit"] = 3
    elif mutant == "protect_plane":
        specs[2]["plane_bit"] = 1
    elif mutant == "context_plane":
        specs[3]["plane_bit"] = 2
    elif mutant == "non_string":
        a["model_version"] = None
    elif mutant == "wrong_scale":
        a["scale"] = 9999
    elif mutant == "surface_namespace":
        specs[0]["name"] = "apk.dex_unavailable"
    elif mutant == "wrong_shapes":
        p["weights_bp"][0] = [0]
    elif mutant == "bool_weight":
        p["weights_bp"][1][0] = True
    elif mutant == "int64_over":
        p["weights_bp"][1][0] = MAX_SAFE_SCORE_ABS
    elif mutant == "delta_over":
        p["interactions_bp"][0]["delta_bp"][1] = -MAX_SAFE_SCORE_ABS
    elif mutant == "reversed_pair":
        p["interactions_bp"][0]["j"] = 0
    elif mutant == "duplicated_pair":
        p["interactions_bp"] *= 2
    elif mutant == "big_list":
        p["interactions_bp"] *= 257
    elif mutant == "peer_guard":
        p["guard_unlock_feature_ids"] = [2]
    elif mutant == "wide_plane":
        p["required_distinct_planes"] = 5
    elif mutant == "thin_plane":
        p["required_distinct_planes"] = 1
    elif mutant == "forged_lead":
        a["heads"]["review"]["produce_investigation_lead"] = True
    elif mutant == "guard_self":
        p["guard_unlock_feature_ids"] = [3]
    elif mutant == "float":
        a["heads"]["review"]["bias_bp"][0] = 0.1
    elif mutant == "missing_parity":
        del a["parity_test_vectors"]
    elif mutant == "too_few":
        del a["parity_test_vectors"][0]
    elif mutant == "wrong_benign":
        a["benign_class"] = "two"
    elif mutant == "overlap_unknown":
        a["undetermined_class"] = "one"
    elif mutant == "nonsorted_ids":
        v["active_feature_ids"] = [1, 0]
    elif mutant == "duplicate_ids":
        v["active_feature_ids"] = [1, 1]
    elif mutant == "boolean_score":
        v["expected_primary_score_bp"] = False
    with pytest.raises(CalibratedModelError):
        seal_artifact(a)


def test_one_plane_guard_and_margin_order_are_distinct() -> None:
    m = parse_unsigned_artifact(_unsigned())
    assert score(m, [0, 3])[0].reason == "insufficient_planes"
    assert score(m, [0, 3])[1].reason == "repack_guard"
    assert score(m, [0, 1, 3])[0].reason == "candidate"
    assert score(m, [0, 1, 2])[0].reason == "benign_margin"
    assert score(m, [0, 1])[0].score_bp == 15
    assert score(m, [0, 1])[1].score_bp == 12
    for ids in ([True, 1], [4], [1, 1], [-1]):
        with pytest.raises(CalibratedModelError):
            score(m, ids)
    with pytest.raises(CalibratedModelError):
        score_head(m, "other", [])


def test_surface_forbids_nonzero_influence_or_guard_and_refuses_unsupported_active_bits() -> None:
    base = _unsigned()
    del base["parity_test_vectors"]
    base["feature_specs"][0]["cost_tier"] = "deep_static"
    base["surface_profile"] = "apk_ondevice_lite"
    with pytest.raises(CalibratedModelError, match="surface_weight"):
        parse_unsigned_artifact(base)
    for h in base["heads"].values():
        for row in h["weights_bp"]:
            row[0] = 0
    with pytest.raises(CalibratedModelError, match="surface_interaction"):
        parse_unsigned_artifact(base)
    for h in base["heads"].values():
        h["interactions_bp"] = []
    model = parse_unsigned_artifact(base)
    with pytest.raises(CalibratedModelError, match="invalid_active_feature_ids"):
        score(model, [0])
    base["heads"]["primary"]["repack_suspected_feature_id"] = 0
    with pytest.raises(CalibratedModelError, match="surface_guard"):
        parse_unsigned_artifact(base)


def test_boundary_exact_large_int_tie_and_short_circuit() -> None:
    a = _unsigned()
    for h in a["heads"].values():
        h.update(
            bias_bp=[0, 0, 0],
            weights_bp=[[0] * 4, [MAX_SAFE_SCORE_ABS, 0, 0, 0], [MAX_SAFE_SCORE_ABS, 0, 0, 0]],
            interactions_bp=[],
            min_runner_up_margin_bp=0,
        )
    model = parse_unsigned_artifact(a)
    assert score(model, [0, 1])[0].type == "one"
    assert score(model, [0, 1])[0].score_bp == MAX_SAFE_SCORE_ABS
    a["heads"]["primary"]["min_runner_up_margin_bp"] = 1
    assert score(parse_unsigned_artifact(a), [0, 1])[0].reason == "runner_up_margin"


@pytest.mark.parametrize(
    ("active", "head", "first_gate"),
    (
        ([], "primary", FirstGate.ZERO_ACTIVE_RISK_FEATURES),
        ([2, 3], "review", FirstGate.ZERO_ACTIVE_RISK_FEATURES),
        ([0, 3], "primary", FirstGate.PLANE_COUNT_BLOCKED),
        ([0, 3], "review", FirstGate.REPACK_GUARD_BLOCKED),
        ([0, 1, 2], "primary", FirstGate.BELOW_BENIGN_MARGIN),
        ([0, 1, 3], "primary", FirstGate.CANDIDATE),
    ),
)
def test_fixed_first_gate_at_existing_scorer_entrypoint(
    active: list[int], head: str, first_gate: FirstGate,
) -> None:
    result = score_head(parse_unsigned_artifact(_unsigned()), head, active)
    assert result.first_gate is first_gate


def test_first_gate_distinguishes_score_and_rank_after_benign_margin() -> None:
    unsigned = _unsigned()
    primary = unsigned["heads"]["primary"]
    primary["min_score_threshold_bp"] = [0, 100, 100]
    primary["min_runner_up_margin_bp"] = 100
    model = parse_unsigned_artifact(unsigned)
    result = score_head(model, "primary", [0, 1])
    assert result.first_gate is FirstGate.BELOW_MIN_SCORE
    assert result.reason == "score_threshold"
    primary["min_score_threshold_bp"] = [0, 3, 3]
    model = parse_unsigned_artifact(unsigned)
    assert score_head(model, "primary", [0, 1]).first_gate is FirstGate.RUNNER_UP_MARGIN_BLOCKED
    # A positively signed bit can be active without offering an evidence plane.
    unsigned["feature_specs"][0]["plane_bit"] = 0
    model = parse_unsigned_artifact(unsigned)
    assert score_head(model, "review", [0]).first_gate is FirstGate.PLANE_COUNT_BLOCKED

"""Exercise the four schema-derived theorems on sealed, non-operational feature vectors."""

import traceback
from dataclasses import replace
from itertools import combinations
from pathlib import Path
from typing import Any

import pytest

from fxapk.calibration import unified_proof
from fxapk.calibration.artifact import (
    CalibratedModelError,
    UnifiedArtifact,
    load_calibrated_weights,
    parity_vector,
    parse_unsigned_artifact,
    score_head,
    seal_artifact,
)
from fxapk.calibration.unified_proof import certify_unified

def certify(source: bytes | Path, *, receipts=(1, 2), allowed=(0, 3), required=(0,), mutex=()):
    return certify_unified(
        source, receipt_feature_ids=receipts, sparse_allowed_ids=allowed,
        sparse_required_ids=required, exclusive_groups=mutex,
    )


def wire(*, bypass=False, blocked_class=False, repack=False) -> bytes:
    specs = [
        dict(
            id=i,
            name=f"shared.net_f{i}",
            plane_bit=plane,
            monotone_sign=sgn,
            surfaces=["web_landing", "apk_forensic_full", "apk_ondevice_lite"],
            cost_tier="fast_ms",
        )
        for i, (plane, sgn) in enumerate(((1, 1), (2, 1), (4, 1), (0, -1), (2, 1)))
    ]
    common = dict(
        repack_guard_enabled=repack,
        repack_suspected_feature_id=(0 if repack else None),
        guard_unlock_feature_ids=([1] if repack else []),
        min_runner_up_margin_bp=0,
        bias_bp=[0, 0, 0],
        min_benign_margin_bp=[0, 1, 1],
    )
    primary = dict(
        **common,
        weights_bp=[[0] * 5, [0, 4, 0, -1, 8 if bypass else 0], [0, 0, 5, -1, 0]],
        interactions_bp=[
            {"i": 0, "j": 1, "delta_bp": [0, 3, 0]},
            {"i": 0, "j": 2, "delta_bp": [0, 0, 2]},
        ],
        required_distinct_planes=2,
        min_score_threshold_bp=[0, 7, 10 if blocked_class else 7],
    )
    review = dict(
        **common,
        weights_bp=[[0] * 5, [4, 0, 0, -1, 0], [0] * 5],
        interactions_bp=[],
        required_distinct_planes=1,
        min_score_threshold_bp=[0, 3, 3],
    )
    data = dict(
        schema_version="2.0",
        model_version="s1",
        scale=10000,
        surface_profile="unified",
        classes=["ok", "A", "B"],
        benign_class="ok",
        undetermined_class="?",
        investigations={},
        heads={"primary": primary, "review": review},
        feature_specs=specs,
    )
    m = parse_unsigned_artifact(data)
    data["parity_test_vectors"] = [
        parity_vector(m, tuple(i for i in range(5) if mask & (1 << i))) for mask in range(32)
    ]
    return seal_artifact(data)


def artifact(**kwargs):
    return load_calibrated_weights(wire(**kwargs))


def prove(**kwargs):
    pytest.importorskip("z3")
    return certify(wire(**kwargs))


def _assert_control_certificate(
    model: UnifiedArtifact, cert: unified_proof.UnifiedCertificate
) -> None:
    assert cert.passed and cert.model_sha256 == model.artifact_sha256
    assert tuple((t.name, t.status) for t in cert.obligations) == (
        ("T1.int64_scores_and_differences", "UNSAT"),
        ("T2.insufficient_planes", "UNSAT"),
        ("T3.benign_no_independent_receipt", "UNSAT"),
        ("T3.any_single_plane", "UNSAT"),
        ("T4.primary.1", "SAT"),
        ("T4.primary.2", "SAT"),
        ("T4.sparse_review_only", "SAT"),
    )
    for t in cert.obligations:
        ids = t.witness_ids
        if t.status == "UNSAT":
            assert ids == ()
            continue
        assert all(type(i) is int and i in model.available_ids for i in ids)
        assert ids == tuple(sorted(set(ids)))
        primary = score_head(model, "primary", ids).type
        if t.name == "T4.sparse_review_only":
            assert {0} <= set(ids) <= {0, 3}
            assert primary == model.undetermined_class
            assert score_head(model, "review", ids).type == "A"
        else:
            assert primary == model.classes[int(t.name.rsplit(".", 1)[1])]


def test_four_theorems_and_nonvacuity_of_every_real_winner():
    _assert_control_certificate(artifact(), prove())


def test_control_certificate_accepts_alternate_witnesses_but_not_a_wrong_digest():
    model, cert = artifact(), prove()
    # In this fixture feature 4 contributes no score to either winning support.
    for extra in ((), (4,)):
        supports = {"T4.primary.1": (0, 1, *extra), "T4.primary.2": (0, 2, *extra)}
        notes = tuple(
            replace(t, witness_ids=supports.get(t.name, t.witness_ids)) for t in cert.obligations
        )
        _assert_control_certificate(model, replace(cert, obligations=notes))
    with pytest.raises(AssertionError):
        _assert_control_certificate(model, replace(cert, model_sha256="0" * 64))


def test_two_weak_planes_without_a_receipt_can_break_T3_even_if_T2_passes():
    r = prove(bypass=True)
    assert not r
    notes = {x.name: x for x in r.obligations}
    assert notes["T2.insufficient_planes"].status == "UNSAT"
    t = notes["T3.benign_no_independent_receipt"]
    assert (t.status, set(t.witness_ids) & {1, 2}) == ("counterexample", set())
    assert score_head(artifact(bypass=True), "primary", t.witness_ids).type == "A"


@pytest.mark.parametrize("kwargs", [{"blocked_class": True}, {"repack": True}])
def test_unreachable_class_is_a_failed_proof_not_vacuous_immunity(kwargs):
    m = artifact(**kwargs)
    predictions = {
        score_head(m, "primary", mask).type for k in range(6) for mask in combinations(range(5), k)
    }
    assert "B" not in predictions
    r = prove(**kwargs)
    assert not r and any(
        t.name == "T4.primary.2" and t.status == "unreachable" for t in r.obligations
    )


def test_sparse_region_must_be_live_and_policy_is_bound():
    pytest.importorskip("z3")
    raw = wire()
    r = certify(raw, required=(0, 3), mutex=((0, 3),))
    assert r.obligations[-1].status == "unreachable"
    assert not r and r.policy_sha256 != certify(raw).policy_sha256


def test_receipt_policy_must_not_reclassify_harmless_or_neutral_flags():
    raw = wire()
    with pytest.raises(ValueError, match="plane-bearing"):
        certify(raw, receipts=(3,))
    with pytest.raises(ValueError, match="cannot contain"):
        certify(raw, allowed=(0, 1))


def test_proof_preserves_opaque_model_load_error(tmp_path: Path) -> None:
    marker = "inert-proof-source-marker"
    caller_marker = "inert-proof-previous-error-marker"
    with pytest.raises(CalibratedModelError, match="^model_file_unreadable$") as caught:
        try:
            raise FileNotFoundError(caller_marker)
        except FileNotFoundError:
            certify(tmp_path / marker)
    rendered = "".join(traceback.format_exception(caught.value))
    assert marker not in rendered
    assert caller_marker not in rendered
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_solver_unavailable_never_authorizes_a_run(monkeypatch):
    def fail(_):
        raise ImportError("not installed")

    monkeypatch.setattr(unified_proof, "import_module", fail)
    result = certify(wire())
    assert result.obligations[0].status == "unavailable" and not result.passed


def test_copied_staging_model_cannot_receive_a_sealed_artifact_certificate():
    model = artifact()
    staged: Any = replace(model, primary=replace(model.primary, bias_bp=(0, 0, 30)))
    assert staged.artifact_sha256 == model.artifact_sha256
    with pytest.raises(ValueError, match="sealed artifact bytes"):
        certify(staged)


def test_formal_entry_rechecks_original_wire_even_from_disk(tmp_path):
    pytest.importorskip("z3")
    raw = wire()
    p = tmp_path / "control.json"
    p.write_bytes(raw)
    model = load_calibrated_weights(raw)
    disk, direct = certify(p), certify(raw)
    # Separate solver calls need not select identical satisfying assignments.
    _assert_control_certificate(model, disk)
    _assert_control_certificate(model, direct)
    assert disk.policy_sha256 == direct.policy_sha256
    assert disk.solver_version == direct.solver_version
    p.write_bytes(raw.replace(b'"model_version":"s1"', b'"model_version":"s2"'))
    with pytest.raises(ValueError, match="artifact_hash_mismatch"):
        certify(p)

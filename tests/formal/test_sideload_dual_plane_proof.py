"""Formal Z3 verification and pre-fit separability proofs for sideload dual-plane model (M3)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from fxapk.calibration.artifact import load_calibrated_weights, score_head
from fxapk.calibration.prefit import Bucket, run_prefit_separability_probe
from fxapk.calibration.unified_proof import certify_unified
from fxapk.core.apk_sig_verify import ApkSignatureVerification
from fxapk.core.sideload_correlator import (
    BINDING_MUTEX_GROUP,
    FEATURE_INDEX,
    RECEIPT_FEATURE_IDS,
    assess_sideload,
)

WEIGHTS_PATH = (
    Path(__file__).resolve().parents[2]
    / "fxapk"
    / "rules"
    / "sideload_dual_plane_weights.v1.json"
)


def _encode_bits(ids: tuple[int, ...]) -> int:
    mask = 0
    for idx in ids:
        mask |= 1 << idx
    return mask


def _synthetic_reports_for_feature_ids(active_ids: tuple[int, ...]) -> dict[str, Any]:
    """Construct inert synthetic reports matching a Z3 witness for production replay."""
    active = set(active_ids)
    apk_meta: dict[str, Any] = {
        "package_name": "com.alpha.hybrid.loader",
        "sample_sha256": "a" * 64,
        "permissions": [],
        "service_capabilities": [],
    }
    apk_findings: list[dict[str, Any]] = []
    apk_leads: list[dict[str, Any]] = []
    apk_endpoints: list[dict[str, Any]] = []
    sig_verification: ApkSignatureVerification | None = None

    if 0 in active:
        apk_meta["is_hardened"] = True
        apk_meta["webview_signal_count"] = 2
    if 1 in active:
        apk_meta["permissions"].append("android.permission.REQUEST_INSTALL_PACKAGES")
        apk_meta["component_totals"] = {"activity": 2}
    if 2 in active:
        apk_meta["service_capabilities"].append("vpn_service")
    if 3 in active:
        apk_meta["permissions"].append("android.permission.RECEIVE_SMS")
    if 4 in active:
        apk_findings.append({"id": "DEX-STRING-POOL-OPAQUE"})
    if 5 in active:
        apk_meta["package_name"] = "com.icbc"
        sig_verification = ApkSignatureVerification(
            verified=True,
            verified_schemes=("v2",),
            signer_cert_sha256="b" * 64,
            is_debug_cert=True,
            signed_package_name="com.icbc",
            sample_sha256="a" * 64,
            reason_code="verified",
            all_verified_signer_sha256s=("b" * 64,),
        )

    surface: dict[str, Any] = {
        "anti_intercept": {"detected": 6 in active},
        "clipboard_bridge": {"detected": 7 in active, "coupled_attribution": 7 in active},
        "dual_platform_trampoline": {
            "dual_platform_cooccurrence": 8 in active,
            "android_apk_trigger": 9 in active,
            "apk_urls": [],
            "ios_urls": [],
            "declared_apk_sha256s": [],
        },
        "business_dom_topology": {
            "invite_only_auth_form": 10 in active,
            "fund_cashier_topology": 11 in active,
            "live_support_widget": 12 in active,
            "trading_task_widget": 13 in active,
        },
    }
    web_endpoints: list[dict[str, Any]] = []
    handoff: dict[str, Any] | None = None
    declared_pair = False

    if 14 in active:
        handoff = {
            "state": "completed",
            "source_archive": {"integrity_verified": True},
            "source_manifest": {
                "attachments": [
                    {
                        "kind": "package",
                        "package_kind": "apk",
                        "complete": True,
                        "sha256": "a" * 64,
                        "validation": {"status": "passed", "reason_code": None},
                    }
                ]
            },
        }
    elif 15 in active:
        web_endpoints.append({"kind": "url", "value": "https://dl.portal-alpha.test/app.apk"})
        apk_endpoints.append({"kind": "url", "value": "https://api.portal-alpha.test/v1/cfg"})
    elif 16 in active:
        declared_pair = True

    return assess_sideload(
        web_report={"meta": {"web_sideload_surface": surface}, "endpoints": web_endpoints},
        apk_report={
            "package_name": apk_meta["package_name"],
            "meta": apk_meta,
            "findings": apk_findings,
            "leads": apk_leads,
            "endpoints": apk_endpoints,
        },
        sig_verification=sig_verification,
        handoff=handoff,
        declared_pair=declared_pair,
    )


def test_unified_proof_certifies_shipped_sideload_weights() -> None:
    pytest.importorskip("z3")
    cert = certify_unified(
        WEIGHTS_PATH,
        receipt_feature_ids=RECEIPT_FEATURE_IDS,
        sparse_allowed_ids=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 16),
        sparse_required_ids=(0, 6, 7, 16),
        exclusive_groups=(BINDING_MUTEX_GROUP,),
    )
    assert cert.passed is True, f"Unified certificate failed: {cert.obligations}"


def test_prefit_separability_probe_zero_conflicts() -> None:
    model = load_calibrated_weights(WEIGHTS_PATH)
    feature_names = tuple(spec.name for spec in model.feature_specs)
    plane_bits = tuple(spec.plane_bit for spec in model.feature_specs)
    risk_mask = sum(
        1 << spec.id for spec in model.feature_specs if spec.monotone_sign > 0
    )
    positives = (
        _encode_bits((0, 6, 7, 14)),
        _encode_bits((1, 6, 8, 15)),
        _encode_bits((5, 6, 7, 14)),
        _encode_bits((0, 10, 11, 14)),
        _encode_bits((2, 11, 12, 15)),
        _encode_bits((0, 6, 7, 16)),
        _encode_bits((0, 10, 11, 16)),
    )
    lawful = (
        _encode_bits(()),
        _encode_bits((0,)),
        _encode_bits((0, 4)),
        _encode_bits((0, 4, 9, 14, 17)),
        _encode_bits((0, 9, 15, 17)),
        _encode_bits((6, 7, 8)),
        _encode_bits((10, 11, 12)),
    )
    m_l1_dropper = _encode_bits((0, 6, 7, 14))
    m_l2_cashier = _encode_bits((0, 10, 11, 15))
    m_l3_review = _encode_bits((0, 6, 7, 16))
    m_oa_clean = _encode_bits((0, 4, 9, 14, 17))
    m_single_plane = _encode_bits((0,))
    buckets = (
        Bucket(mask=m_l1_dropper, benign=0, positive=3),
        Bucket(mask=m_l2_cashier, benign=0, positive=2),
        Bucket(mask=m_l3_review, benign=1, positive=2),
        Bucket(mask=m_oa_clean, benign=2000, positive=0),
        Bucket(mask=m_single_plane, benign=8000, positive=0),
    )
    probe = run_prefit_separability_probe(
        feature_names=feature_names,
        risk_mask=risk_mask,
        positives=positives,
        lawful=lawful,
        buckets=buckets,
        primary_targets=(m_l1_dropper, m_l2_cashier),
        review_targets=(m_l1_dropper, m_l2_cashier, m_l3_review),
        benign_total=10001,
        feature_plane_bits=plane_bits,
        min_planes=3,
    )
    assert probe.passed is True
    assert probe.reasons == ()
    assert probe.distinct_l1_conflict_pairs == 0
    assert probe.top_l1_conflicts == ()


def test_z3_four_sideload_theorems_and_enterprise_oa_safety() -> None:
    z3 = pytest.importorskip("z3")
    model = load_calibrated_weights(WEIGHTS_PATH)
    specs = model.feature_specs
    n = len(specs)

    x = [z3.Bool(f"f{i}") for i in range(n)]
    m1_exempt = z3.Bool("m1_exempt")
    solver = z3.Solver()
    solver.set(timeout=5000)

    # Binding exclusivity: at most one of {L1(14), L2(15), L3(16)}.
    solver.add(z3.PbLe([(x[i], 1) for i in BINDING_MUTEX_GROUP], 1))

    def _ind(expr: Any, name: str) -> Any:
        iv = z3.Int(name)
        solver.add(iv == z3.If(expr, 1, 0), iv >= 0, iv <= 1)
        return iv

    first = [_ind(x[i], f"b_{i}") for i in range(n)]
    pairs = sorted({(t.i, t.j) for h in (model.primary, model.review) for t in h.interactions_bp})
    second = {(i, j): _ind(z3.And(x[i], x[j]), f"p_{i}_{j}") for i, j in pairs}

    plane0 = z3.Or(*(x[s.id] for s in specs if s.plane_bit == 1))
    plane1 = z3.Or(*(x[s.id] for s in specs if s.plane_bit == 2))
    plane2 = z3.Or(*(x[s.id] for s in specs if s.plane_bit == 4))
    plane3 = z3.Or(*(x[s.id] for s in specs if s.plane_bit == 8))
    distinct_planes = z3.Sum([z3.If(p, 1, 0) for p in (plane0, plane1, plane2, plane3)])

    def _head_wins(head: Any) -> list[Any]:
        scores = []
        for c, bias in enumerate(head.bias_bp):
            terms = [first[i] * w for i, w in enumerate(head.weights_bp[c]) if w]
            terms += [second[t.i, t.j] * t.delta_bp[c] for t in head.interactions_bp if t.delta_bp[c]]
            scores.append(z3.IntVal(bias) + z3.Sum(terms))
        wins = []
        for c in range(1, len(scores)):
            rivals = [r for r in range(1, len(scores)) if r != c]
            order = [scores[c] > scores[r] if r < c else scores[c] >= scores[r] for r in rivals]
            margins = [scores[c] - scores[r] >= head.min_runner_up_margin_bp for r in (rivals or [0])]
            wins.append(
                z3.And(
                    distinct_planes >= head.required_distinct_planes,
                    *order,
                    *margins,
                    scores[c] >= head.min_score_threshold_bp[c],
                    scores[c] - scores[0] >= head.min_benign_margin_bp[c],
                )
            )
        return wins

    raw_primary_wins = _head_wins(model.primary)
    raw_review_wins = _head_wins(model.review)
    # Full decision circuit with M1 host exemption gate outside both heads.
    final_primary = z3.And(z3.Not(m1_exempt), z3.Or(*raw_primary_wins))
    final_review = z3.And(z3.Not(m1_exempt), z3.Or(*raw_review_wins))

    def _check_unsat(formula: Any, label: str) -> None:
        solver.push()
        try:
            solver.add(formula)
            assert solver.check() == z3.unsat, f"{label} produced counterexample: {solver.model()}"
        finally:
            solver.pop()

    # Theorem 1: M1 verified exemption => primary == False AND review == False.
    _check_unsat(z3.And(m1_exempt, z3.Or(final_primary, final_review)), "Theorem 1 (M1 exemption)")

    # Theorem 2: Plane 0 alone (both Plane 1 and Plane 2 off) => primary == False.
    _check_unsat(
        z3.And(z3.Not(plane1), z3.Not(plane2), final_primary),
        "Theorem 2 (Plane 0 only cannot trigger primary)",
    )

    # Theorem 3: L3_DECLARED_UNVERIFIED or NONE (neither L1 nor L2) => primary == False,
    # even when all Plane 0 + Plane 1 + Plane 2 features fire simultaneously.
    l1_id = FEATURE_INDEX["shared.net_binding_l1_delivery_hash"]
    l2_id = FEATURE_INDEX["shared.net_binding_l2_embedded_origin"]
    no_hard_binding = z3.And(z3.Not(x[l1_id]), z3.Not(x[l2_id]))
    _check_unsat(z3.And(no_hard_binding, final_primary), "Theorem 3 (L3/NONE cannot trigger primary)")

    # Theorem 3 (review reachability): L3 can still reach review for human triage.
    solver.push()
    try:
        solver.add(no_hard_binding, x[16], final_review, z3.Not(final_primary))
        assert solver.check() == z3.sat
        m = solver.model()
        witness = tuple(i for i in range(n) if z3.is_true(m.eval(x[i], model_completion=True)))
        assert score_head(model, "primary", witness).type == model.undetermined_class
        assert score_head(model, "review", witness).type in model.classes[1:]
    finally:
        solver.pop()

    # Theorem 4 (necessity): primary == True requires not exempt, L1/L2, Plane 0, and (Plane 1 or Plane 2).
    necessary = z3.And(
        z3.Not(m1_exempt),
        z3.Or(x[l1_id], x[l2_id]),
        plane0,
        z3.Or(plane1, plane2),
    )
    _check_unsat(z3.And(final_primary, z3.Not(necessary)), "Theorem 4 (primary necessity)")

    # Theorem 4 (Monotonicity): primary => review across the entire 2^18 Boolean cube.
    _check_unsat(
        z3.And(final_primary, z3.Not(final_review)),
        "Theorem 4 (primary => review monotonicity)",
    )

    # Theorem 4 (Full Enterprise OA non-FP): Even when ALL dual-use enterprise OA features
    # {0: hardened_webview, 1: REQUEST_INSTALL_PACKAGES self-update, 4: opaque_dex,
    #  8: dual_platform (.apk+.mobileconfig/.ipa), 9: direct_apk, 12: IT helpdesk live-support,
    #  14/15: L1/L2 same-origin} are ON simultaneously (even without protective bit b17!),
    # primary MUST remain UNSAT!
    high_risk_only = [x[i] for i in (2, 3, 5, 6, 7, 10, 11, 13)]
    full_enterprise_oa = z3.And(
        z3.Not(m1_exempt),
        z3.Or(x[l1_id], x[l2_id]),
        *(z3.Not(f) for f in high_risk_only),
    )
    _check_unsat(
        z3.And(full_enterprise_oa, final_primary),
        "Theorem 4 (Full Enterprise OA dual-use subset cannot trigger primary)",
    )

    # Minimal clean Enterprise OA (b0 + b4 + b9 + L1/L2 + protective b17) abstains at BOTH primary and review.
    minimal_oa_forbidden = [x[i] for i in (1, 2, 3, 5, 6, 7, 8, 10, 11, 12, 13)]
    clean_enterprise_oa = z3.And(
        z3.Not(m1_exempt),
        z3.Or(x[l1_id], x[l2_id]),
        *(z3.Not(f) for f in minimal_oa_forbidden),
    )
    _check_unsat(
        z3.And(clean_enterprise_oa, z3.Or(final_primary, final_review)),
        "Theorem 4 (Clean Enterprise OA portal abstains at both primary and review)",
    )

    # Theorem 4 (SAT reachability + end-to-end replay through production assess_sideload):
    for cls_idx, win_expr in enumerate(raw_primary_wins, start=1):
        solver.push()
        try:
            solver.add(z3.Not(m1_exempt), win_expr, z3.Not(x[17]))
            assert solver.check() == z3.sat, f"Class {model.classes[cls_idx]} unreachable"
            m = solver.model()
            witness = tuple(i for i in range(n) if z3.is_true(m.eval(x[i], model_completion=True)))
            replayed = _synthetic_reports_for_feature_ids(witness)
            assert replayed["primary"]["triggered"] is True
            assert replayed["primary"]["type"] == model.classes[cls_idx]
        finally:
            solver.pop()

    # Explicitly lock cryptographic feature-5-only Plane 0 replay through production assess_sideload.
    replayed_f5 = _synthetic_reports_for_feature_ids((5, 6, 7, 14))
    assert replayed_f5["active_feature_ids"] == [5, 6, 7, 14]
    assert replayed_f5["primary"]["triggered"] is True
    assert replayed_f5["primary"]["type"] == "sideload_dropper_hybrid"

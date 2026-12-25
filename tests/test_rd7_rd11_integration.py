from __future__ import annotations

import pytest

from fxapk.analyzers.certificate import _certificate_template_hint
from fxapk.core._rd7_linkage import load_bundled_rule_calibration
from fxapk.core.linkage import rank_link_candidates, rank_link_candidates_advisory


def test_calibration_is_opt_in_and_keeps_baseline() -> None:
    cal = load_bundled_rule_calibration()
    assert {49, 59, 69} <= set(cal.calibrated_caps.values())
    baseline = rank_link_candidates([])
    projected = rank_link_candidates_advisory([])
    hint = projected.pop("advisory_calibration")
    assert hint["status"] == "advisory_applied"
    assert hint["advisory_only"] is True
    assert hint["automated_actions_enabled"] is False
    assert projected == baseline
    with pytest.raises(ValueError):
        rank_link_candidates_advisory([], limit=21)


def test_certificate_hint_does_not_become_identity() -> None:
    original = {"subject": "CN=Test", "issuer": "CN=Test", "sha256": "a" * 64}
    result = _certificate_template_hint(original)
    assert result is not None
    assert result["decision_kind"] == "heuristic_candidate"
    assert result["identity_proof"] is False
    assert result["ownership_verified"] is False
    assert result["strong_anchor_equivalent"] is False
    assert original["sha256"] == "a" * 64
    assert "sha256" not in result

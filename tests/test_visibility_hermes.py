"""Synthetic regression coverage for the optional Hermes-only visibility dimension."""
from __future__ import annotations

from typing import Any

import pytest

from fxapk.core.visibility import assess, with_hermes_coverage


def _receipt(status: str, **overrides: object) -> dict[str, Any]:
    return {
        "provenance": "derived-hermes",
        "host_only": True,
        "runtime_observed": False,
        "closure_evidence": False,
        "status": status,
        "member_count": 1,
        "inspected_members": [{"status": "ok", "member": "hidden.synthetic", "coverage_gap": None}],
        "coverage_gaps": [],
        "skipped_members": [],
        **overrides,
    }


@pytest.mark.parametrize(("status", "expected"), [
    ("ok", "complete"), ("partial", "partial"), ("failed", "failed"),
    ("skipped", "unavailable"), ("unavailable", "unavailable"),
])
def test_hermes_is_supplemental_only(status: str, expected: str) -> None:
    base = assess({"meta": {"dex_available": False}})
    projected = with_hermes_coverage(base, _receipt(status))
    assert "supplemental" not in base
    assert projected == {**base, "supplemental": {"hermes": {"visibility": expected}}}
    assert project_supplemented(projected, _receipt("ok")) == expected


def project_supplemented(base: dict[str, Any], raw: object) -> str:
    return with_hermes_coverage(base, raw)["supplemental"]["hermes"]["visibility"]


def test_worst_gap_survives_success_in_either_order() -> None:
    base = {"supplemental": {"other": {"visibility": "unknown"}}, "claims": {"guard": True}}
    failed = with_hermes_coverage(base, _receipt("failed"))
    complete = with_hermes_coverage(base, _receipt("ok"))
    assert with_hermes_coverage(failed, _receipt("ok")) == failed
    assert with_hermes_coverage(complete, _receipt("failed")) == failed
    assert with_hermes_coverage(failed, _receipt("failed")) == failed
    assert failed["supplemental"]["other"] == {"visibility": "unknown"}


@pytest.mark.parametrize(("overrides", "expected"), [
    ({"host_only": 1}, "unknown"),
    ({"closure_evidence": True}, "unknown"),
    ({"runtime_observed": True}, "unknown"),
    ({"provenance": "runtime"}, "unknown"),
    ({"status": []}, "unknown"),
    ({"member_count": True}, "unknown"),
    ({"member_count": 2}, "unknown"),
    ({"inspected_members": [{"status": "failed"}]}, "unknown"),
    ({"inspected_members": [{"status": "ok", "coverage_gap": None}]}, "unknown"),
    ({"inspected_members": [{"status": "ok", "member": "same.hbc"}]}, "unknown"),
    ({"member_count": 2, "inspected_members": [
        {"status": "ok", "member": "same.hbc", "coverage_gap": None},
        {"status": "ok", "member": "same.hbc", "coverage_gap": None},
    ]}, "unknown"),
    ({"inspected_members": [
        {"status": "ok", "member": "gapped.hbc", "coverage_gap": "fixture_gap"},
    ]}, "partial"),
    ({"coverage_gaps": "synthetic"}, "unknown"),
    ({"coverage_gaps": ["synthetic"]}, "partial"),
    ({"skipped_members": ["hidden.synthetic"]}, "partial"),
])
def test_malformed_or_contradictory_hermes_never_upgrades_coverage(
    overrides: dict[str, Any], expected: str,
) -> None:
    assert project_supplemented({}, _receipt("ok") | overrides) == expected


@pytest.mark.parametrize("current", [None, {"status": "ok"}, _receipt("ok", host_only=False)])
def test_saved_complete_cannot_upgrade_invalid_current_hermes_receipt(current: object) -> None:
    saved = {"supplemental": {"hermes": {"visibility": "complete"}}}
    assert project_supplemented(saved, current) == "unknown"
    reassessed = assess({"meta": {"visibility": saved, "hermes_analysis": current}})
    assert reassessed["supplemental"]["hermes"]["visibility"] == "unknown"


def test_refresh_keeps_hermes_gap_without_changing_existing_claims() -> None:
    meta = {"dex_available": False}
    older = assess({"meta": {**meta, "hermes_analysis": _receipt("partial")}})
    refreshed = assess({
        "meta": {**meta, "hermes_analysis": _receipt("ok"), "visibility": older},
    })
    assert older == refreshed
    assert refreshed == {
        **assess({"meta": meta}), "supplemental": {"hermes": {"visibility": "partial"}},
    }

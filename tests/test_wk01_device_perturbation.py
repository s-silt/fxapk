"""Synthetic receipts only: no device, live IO, or executable sample."""
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from fxapk.dynamic.capture_safety import compare_rounds, round_safety
from fxapk.dynamic.capture_sequence import run_rounds

_PACKAGE = "com.example.synthetic"
_IDENTITY = {"package": _PACKAGE, "uid": 10042, "pid": 123, "process_start": "4200"}


def _verify_round(record):
    return dict(
        record, artifact_verified=True, package_matches=True, identity_which="original",
        original_sample_sha256="d" * 64,
    )


def _receipt(root: Path, **changes):
    raw = b"WK01 synthetic device-state observation\n"
    path = root / "observation.txt"
    path.write_bytes(raw)
    return {
        "schema_version": "capture-safety-check/1",
        "onboarding": "passed", "network": "passed",
        "action_plan_sha256": "a" * 64,
        "initial_state_sha256": "b" * 64,
        "environment_sha256": "c" * 64,
        "evidence_refs": [{"path": path.name, "sha256": hashlib.sha256(raw).hexdigest()}],
        **changes,
    }


def _observation(check):
    return {"requested_package": _PACKAGE, "target_foreground_confirmed": True, "safety_check": check}


def test_existing_capture_rounds_distinguish_three_sources_and_keep_unknown_gaps(tmp_path):
    def runner(package, *, out, mode, **kwargs):
        assert package == _PACKAGE
        root = Path(out)
        root.mkdir()
        (root / "runtime_report.json").write_text("{}", encoding="utf-8")
        clean = _receipt(root)
        if mode == "floor-only":
            return {"status": "done", "ui_observations": [_observation(clean)]}
        changed = dict(
            clean, target_process_identity=_IDENTITY, process_observation=dict(_IDENTITY),
            device_state_changes={"adb": True, "accessibility": True, "permissions": True},
        )
        return {
            "status": "done",
            "capture_signals": {"proxy_set": True, "reverse_set": 1, "floor_started": False},
            "ui_observations": [
                _observation(changed),
                _observation(dict(clean, target_process_identity=_IDENTITY, process_observation=_IDENTITY)),
            ],
        }

    records = run_rounds(_PACKAGE, report={}, unpacked=False, out_dir=str(tmp_path), runner=runner)
    baseline, probe = map(_verify_round, records[:2])
    assert [row["status"] for row in (baseline, probe)] == ["done", "done"]
    impact = probe["capture_safety"]["device_perturbation"]
    assert impact == {
        "tool_recorded_actions": ["proxy_set"],
        "target_process_observation": "producer_assertion_with_matching_process_identity",
        "gaps": ["accessibility_state_change_source_unknown", "adb_state_change_source_unknown",
                 "permissions_state_change_source_unknown"],
        "review_only": True,
    }
    result = compare_rounds([baseline, probe])
    comparison = result["comparisons"][0]
    assert comparison["status"] == "inconclusive"
    assert comparison["gaps"] == ["instrumented_device_perturbation_requires_review"]
    assert comparison["causal_attribution"] == "not_established"
    assert result["non_interference_proven"] is False


@pytest.mark.parametrize("override", [
    {"uid": 10043}, {"pid": 124}, {"process_start": "4201"},
    {"process_start": None}, {"uid": True}, {"package": "com.example.other"},
])
def test_target_requires_full_matching_identity(tmp_path, override):
    check = _receipt(
        tmp_path, target_process_identity=_IDENTITY, process_observation={**_IDENTITY, **override},
    )
    out = round_safety(
        {"status": "done", "output_dir": str(tmp_path)},
        {"ui_observations": [_observation(check)]}, _PACKAGE,
    )
    assert out["device_perturbation"]["target_process_observation"] == "unverified"
    assert out["device_perturbation"]["gaps"] == ["target_process_identity_unverified"]


def test_verified_later_receipt_does_not_clear_earlier_invalid_state_receipt(tmp_path):
    clean = _receipt(tmp_path, device_state_changes={"adb": False})
    invalid = dict(
        clean, device_state_changes={"adb": True},
        evidence_refs=[{"path": "observation.txt", "sha256": "e" * 64}],
    )
    result = {"ui_observations": [_observation(invalid), _observation(clean)]}
    out = round_safety({"status": "done", "output_dir": str(tmp_path)}, result, _PACKAGE)
    assert out["device_perturbation"]["gaps"] == ["device_state_change_unverified"]


@pytest.mark.parametrize("changes", [{"adb": "false"}, {"other": True}, [], {}])
def test_malformed_state_change_is_a_gap(tmp_path, changes):
    check = _receipt(tmp_path, device_state_changes=changes)
    result = {"ui_observations": [_observation(check)]}
    out = round_safety({"status": "done", "output_dir": str(tmp_path)}, result, _PACKAGE)
    assert out["device_perturbation"]["gaps"] == ["device_state_change_unverified"]


def test_target_observation_does_not_reuse_evidence_from_superseded_check(tmp_path):
    scoped = _receipt(
        tmp_path, target_process_identity=_IDENTITY, process_observation=_IDENTITY,
        device_state_changes={"adb": True},
    )
    cleared = dict(scoped)
    del cleared["target_process_identity"], cleared["process_observation"]
    cleared["device_state_changes"] = {"adb": False}
    result = {"ui_observations": [_observation(scoped), _observation(cleared)]}
    out = round_safety({"status": "done", "output_dir": str(tmp_path)}, result, _PACKAGE)
    assert out["device_perturbation"]["target_process_observation"] == "not_checked"
    assert out["device_perturbation"]["gaps"] == ["adb_state_change_source_unknown"]

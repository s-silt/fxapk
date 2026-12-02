"""FB-A regressions: equal duplicate parents merge, conflicts block, survey rows reconcile."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from fxapk.core.phase2.inventory import InventoryLimits, build_inventory
from fxapk.commands.phase2 import main
from fxapk.core.phase2.preparation import prepare_case_materials
from fxapk.core.phase2.survey import SurveyError, load_survey
from tests.phase2_fixtures import write_verified_package
from tests.test_phase2_survey import _case


def _finding(evidences: list[dict[str, str]], **extra: object) -> dict[str, object]:
    return {"id": "RULE-1", "title": "t", "description": "d", "severity": "low",
            "evidences": evidences, **extra}


def _ev(evidence_id: str, scope: str = "case_evidence", **extra: str) -> dict[str, str]:
    return {"evidence_id": evidence_id, "scope": scope, **extra}


def test_equal_duplicates_merge_and_keep_every_location(tmp_path: Path) -> None:
    case = tmp_path / "case"
    write_verified_package(case, "pkg", findings=[
        _finding([_ev("ev-a", file="a.java"), _ev("ev-a", file="a2.java")]),
        _finding([_ev("ev-b"), _ev("ev-a", file="a3.java")]),
    ])
    inventory = build_inventory(case)
    assert not inventory.issues
    by_evidence = {c.evidence_id: c for c in inventory.candidates}
    assert sorted(by_evidence) == ["ev-a", "ev-b"]
    assert len(inventory.candidates) == 2
    locations = by_evidence["ev-a"].evidence_locations
    assert [loc.rsplit(":", 2)[-2:] for loc in locations] == [
        ["findings[0]", "evidences[0]"], ["findings[0]", "evidences[1]"],
        ["findings[1]", "evidences[1]"],
    ]
    assert len(set(locations)) == 3
    assert by_evidence["ev-b"].evidence_locations[0].endswith("findings[1]:evidences[0]")
    assert build_inventory(case).fingerprint == inventory.fingerprint
    # Canonical on-disk rows keep the 1.0 shape; locations stay in memory.
    assert all("evidence_locations" not in row for row in inventory.to_dict()["candidates"])


@pytest.mark.parametrize("change", [{"severity": "high"}, {"extra_field": 1}])
def test_conflicting_duplicates_still_block(tmp_path: Path, change: dict[str, object]) -> None:
    case = tmp_path / "case"
    second = _finding([_ev("ev-b")])
    second.update(change)
    write_verified_package(case, "pkg", findings=[_finding([_ev("ev-a")]), second])
    inventory = build_inventory(case)
    assert [issue.code for issue in inventory.issues] == ["duplicate_parent_id"]
    assert inventory.issues[0].location.endswith("findings[1]")
    # The conflicting row contributes no evidence; nothing is coalesced.
    assert {c.evidence_id for c in inventory.candidates} == {"ev-a"}


def test_equal_duplicates_with_empty_and_present_evidence_stay_distinct(tmp_path: Path) -> None:
    case = tmp_path / "case"
    write_verified_package(case, "pkg", leads=[
        {"category": "IP", "value": "100.64.9.9", "source_refs": []},
        {"category": "IP", "value": "100.64.9.9", "source_refs": [_ev("ev-x")]},
        {"category": "IP", "value": "100.64.9.9", "source_refs": []},
    ])
    inventory = build_inventory(case)
    assert not inventory.issues
    rows = {(c.evidence_id, c.has_evidence): c.evidence_locations for c in inventory.candidates}
    assert set(rows) == {("__parent__", False), ("ev-x", True)}
    assert [loc.rsplit(":", 1)[-1] for loc in rows[("__parent__", False)]] == ["leads[0]", "leads[2]"]


def test_location_budget_allows_equal_bound_and_blocks_next_location(tmp_path: Path) -> None:
    case = tmp_path / "case"
    write_verified_package(case, "pkg", findings=[
        _finding([_ev("ev-a", file="a.java"), _ev("ev-a", file="a2.java"), _ev("ev-a", file="a3.java")]),
    ])
    ok = build_inventory(case, InventoryLimits(max_total_evidence_locations=3))
    assert not ok.issues
    assert len(ok.candidates[0].evidence_locations) == 3
    blocked = build_inventory(case, InventoryLimits(max_total_evidence_locations=2))
    assert [i.code for i in blocked.issues] == ["resource_limit_exceeded"]
    assert "evidence location count exceeds 2" in blocked.issues[0].detail
    assert blocked.issues[0].location.endswith("evidences[2]")


def test_location_budget_is_case_wide_across_reports(tmp_path: Path) -> None:
    case = tmp_path / "case"
    write_verified_package(case, "pkg-a", findings=[_finding([_ev("ev-a"), _ev("ev-a")])])
    write_verified_package(case, "pkg-b", findings=[_finding([_ev("ev-b"), _ev("ev-c")])])
    ok = build_inventory(case, InventoryLimits(max_total_evidence_locations=4))
    assert not ok.issues
    assert sum(len(c.evidence_locations) for c in ok.candidates) == 4
    blocked = build_inventory(case, InventoryLimits(max_total_evidence_locations=3))
    assert [i.code for i in blocked.issues] == ["resource_limit_exceeded"]
    # Distinct-candidate bound stays independent of the location bound.
    assert not build_inventory(case, InventoryLimits(max_total_candidates=3)).issues


@pytest.mark.parametrize("value", [0, -1, True, 1.5])
def test_location_budget_rejects_invalid_limit(value: object) -> None:
    with pytest.raises(ValueError):
        InventoryLimits(max_total_evidence_locations=value)  # type: ignore[arg-type]


def _write(tmp_path: Path, payload: object) -> Path:
    path = tmp_path / "survey-input.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_survey_keeps_each_reset_and_unknown_connection_with_window(tmp_path: Path) -> None:
    case_dir, _, survey = _case(tmp_path, captures=2)
    survey["status"] = "partial"
    survey["endpoints"] = [
        {"ip": "100.64.1.1:443", "observations": [
            {"state": "established", "capture_window": "w1"},
            {"state": "established_then_reset", "capture_window": "w1"},
            {"state": "established_then_reset", "capture_window": "w2"},
        ]},
        {"ip": "[2001:db8:0::1]:80", "observations": [
            {"state": "syn_only"}, {"state": "syn_only", "capture_window": "w2"},
        ]},
    ]
    assessed = load_survey(_write(tmp_path, survey), inventory=build_inventory(case_dir), case_dir=case_dir)
    assert assessed.assessment == "partial"
    assert assessed.established_hosts == frozenset({"100.64.1.1"})
    assert [c.to_dict() for c in assessed.connections] == [
        {"location": "endpoints[0].observations[1]", "peer": "100.64.1.1",
         "state": "established_then_reset", "capture_window": "w1", "capture_window_recorded": True},
        {"location": "endpoints[0].observations[2]", "peer": "100.64.1.1",
         "state": "established_then_reset", "capture_window": "w2", "capture_window_recorded": True},
        {"location": "endpoints[1].observations[0]", "peer": "2001:db8::1",
         "state": "syn_only", "capture_window": None, "capture_window_recorded": False},
        {"location": "endpoints[1].observations[1]", "peer": "2001:db8::1",
         "state": "syn_only", "capture_window": "w2", "capture_window_recorded": True},
    ]
    # One for one: every non-established original row has exactly one summary row.
    original = [f"endpoints[{i}].observations[{j}]" for i, ep in enumerate(survey["endpoints"])
                for j, ob in enumerate(ep["observations"]) if ob["state"] != "established"]
    assert [c.location for c in assessed.connections] == original


def test_legacy_survey_keeps_unknown_state_rows(tmp_path: Path) -> None:
    case_dir, _, _ = _case(tmp_path)
    legacy = {"endpoints": [{"ip": "100.64.5.5", "observations": [
        {"state": "unknown", "capture_window": "w9"}, {"state": "reset", "capture_window": 7},
    ]}]}
    assessed = load_survey(_write(tmp_path, legacy), inventory=build_inventory(case_dir), case_dir=case_dir)
    assert assessed.assessment == "unassessed"
    assert [(c.state, c.capture_window) for c in assessed.connections] == [("unknown", "w9"), ("reset", None)]


def test_versioned_survey_rejects_malformed_window(tmp_path: Path) -> None:
    case_dir, _, survey = _case(tmp_path)
    survey["endpoints"] = [{"ip": "100.64.1.1", "observations": [
        {"state": "syn_only", "capture_window": "bad\nwindow"}]}]
    with pytest.raises(SurveyError):
        load_survey(_write(tmp_path, survey), inventory=build_inventory(case_dir), case_dir=case_dir)


def _gated_preparation(tmp_path: Path, evidence_values: str = "omit") -> tuple[dict, dict]:
    case_dir, _, survey = _case(tmp_path, captures=2)
    survey["status"] = "partial"
    survey["capture_bindings"][0]["capture_window"] = "w1"
    survey["capture_bindings"][1]["capture_window"] = "w2"
    survey["endpoints"] = [{"ip": "198.51.100.9:443", "observations": [
        {"state": "established_then_reset", "capture_window": "w1"},
        {"state": "unknown", "capture_window": "w1"},  # repeated row, not deduplicated
        {"state": "unknown", "capture_window": "w1"},
        {"state": "reset", "capture_window": "label-without-binding"},
        {"state": "reset"},
    ]}]
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, survey))]) == 0
    return prepare_case_materials(case_dir, evidence_values=evidence_values), survey


def test_preparation_projects_bound_survey_rows_one_for_one_without_peer(tmp_path: Path) -> None:
    output, survey = _gated_preparation(tmp_path)
    projected = output["survey"]
    assert projected["status"] == "bound" and projected["assessment"] == "partial"
    assert projected["state_counts"] == {"established_then_reset": 1, "reset": 2, "unknown": 2}
    rows = projected["connections"]
    assert [row["row_ref"] for row in rows] == [f"endpoints[0].observations[{i}]" for i in range(5)]
    digest = survey["capture_bindings"][0]["sha256"]
    bound = {"binding": "capture_bindings[0]", "capture_sha256": digest}
    assert [row["capture_window_ref"] for row in rows] == [bound, bound, bound, None, None]
    assert [row["capture_window_verified"] for row in rows] == [True, True, True, False, False]
    assert [row["capture_window_recorded"] for row in rows] == [True, True, True, True, False]
    assert "198.51.100.9" not in json.dumps(output)
    assert "label-without-binding" not in json.dumps(output)


def test_preparation_raw_mode_shows_validated_peer(tmp_path: Path) -> None:
    output, _ = _gated_preparation(tmp_path, "raw")
    rows = output["survey"]["connections"]
    assert {row["peer"] for row in rows} == {"198.51.100.9"}
    assert {row["peer_port"] for row in rows} == {443}
    # An unbound label is unverified and never echoed, even in raw mode.
    assert rows[3]["capture_window"] is None
    assert rows[3]["capture_window_ref"] is None
    assert rows[0]["capture_window"] == "w1"
    assert "label-without-binding" not in json.dumps(output)


def test_preparation_blocks_tampered_survey_snapshot(tmp_path: Path) -> None:
    case_dir, _, survey = _case(tmp_path)
    survey["status"] = "partial"
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, survey))]) == 0
    (case_dir / "phase2/survey.json").write_text(json.dumps({**survey, "endpoints": [
        {"ip": "198.51.100.9", "observations": [{"state": "reset"}]}]}), encoding="utf-8")
    output = prepare_case_materials(case_dir)
    assert output["state"] == "blocked"
    assert output["survey"] == {"status": "blocked", "reason": "survey_snapshot_unbound"}


def test_versioned_reset_and_unknown_never_establish(tmp_path: Path) -> None:
    case_dir, _, survey = _case(tmp_path)
    survey["endpoints"] = [{"ip": "100.64.1.1", "observations": [{"state": "reset"}, {"state": "unknown"}]}]
    assessed = load_survey(_write(tmp_path, survey), inventory=build_inventory(case_dir), case_dir=case_dir)
    assert assessed.established_hosts == frozenset()
    assert [c.state for c in assessed.connections] == ["reset", "unknown"]


def test_preparation_keeps_legacy_shape_without_duplicates_or_survey(tmp_path: Path) -> None:
    case_dir, _, _ = _case(tmp_path)
    output = prepare_case_materials(case_dir)
    assert "evidence_locations" not in output
    assert "survey" not in output
    assert all("evidence_locations" not in row for row in build_inventory(case_dir).to_dict()["candidates"])


def test_preparation_exposes_coalesced_locations(tmp_path: Path) -> None:
    case = tmp_path / "case"
    write_verified_package(case, "pkg", findings=[
        _finding([_ev("ev-a")]), _finding([_ev("ev-b")]),
    ], leads=[{"category": "IP", "value": "100.64.2.2", "source_refs": [_ev("ev-c")]}])
    output = prepare_case_materials(case)
    inventory = build_inventory(case)
    by_id = {c.candidate_id: c for c in inventory.candidates}
    rows = output["evidence_locations"]
    # Both evidence IDs occur once but share a coalesced parent; the
    # ordinary lead row keeps its legacy shape.
    assert sorted(by_id[r["candidate_id"]].evidence_id for r in rows) == ["ev-a", "ev-b"]
    assert all(len(r["locations"]) == 1 for r in rows)
    assert all("evidence_locations" not in row for row in inventory.to_dict()["candidates"])
    assert [len(c.evidence_locations) for c in inventory.candidates] == [1, 1, 1]


def test_preparation_with_survey_lists_every_candidate_location(tmp_path: Path) -> None:
    output, _ = _gated_preparation(tmp_path)
    assert [len(row["locations"]) for row in output["evidence_locations"]] == [1]


def test_preparation_normalizes_legacy_states_without_echo(tmp_path: Path) -> None:
    case_dir, _, _ = _case(tmp_path)
    legacy = {"endpoints": [{"ip": "100.64.5.5", "observations": [
        {"state": "private-label-x", "capture_window": "secret-window"},
        {"state": "unknown"}, {"state": "reset"},
    ]}]}
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, legacy))]) == 0
    for mode in ("omit", "raw"):
        projected = prepare_case_materials(case_dir, evidence_values=mode)["survey"]
        assert projected["status"] == "bound" and projected["assessment"] == "unassessed"
        assert projected["state_counts"] == {"reset": 1, "unknown": 2}
        rows = projected["connections"]
        assert [(r["row_ref"], r["state"], r["source_state_recognized"]) for r in rows] == [
            ("endpoints[0].observations[0]", "unknown", False),
            ("endpoints[0].observations[1]", "unknown", True),
            ("endpoints[0].observations[2]", "reset", True),
        ]
        text = json.dumps(projected)
        assert "private-label-x" not in text and "secret-window" not in text


def test_preparation_blocks_receipt_for_other_inventory(tmp_path: Path) -> None:
    case_dir, _, survey = _case(tmp_path)
    survey["status"] = "partial"
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, survey))]) == 0
    receipt_path = case_dir / "phase2/gate-receipt.json"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    receipt["inventory_fingerprint"] = "a" * 64
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    output = prepare_case_materials(case_dir)
    assert output["state"] == "blocked"
    assert output["survey"] == {"status": "blocked", "reason": "survey_receipt_unbound"}


def test_preparation_distinguishes_declared_but_unavailable_snapshot(tmp_path: Path) -> None:
    case_dir, _, survey = _case(tmp_path)
    survey["status"] = "partial"
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, survey))]) == 0
    (case_dir / "phase2/survey.json").unlink()
    output = prepare_case_materials(case_dir)
    assert output["survey"] == {"status": "blocked", "reason": "survey_snapshot_unavailable"}


def test_rerun_gate_without_survey_supersedes_retained_snapshot(tmp_path: Path) -> None:
    case_dir, _, survey = _case(tmp_path)
    survey["status"] = "partial"
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, survey))]) == 0
    assert main(["gate", "--case-dir", str(case_dir)]) == 0
    receipt_path = case_dir / "phase2/gate-receipt.json"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert "survey_sha256" not in receipt and "survey_assessment" not in receipt
    snapshot = case_dir / "phase2/survey.json"
    snapshot.write_bytes(b"{not json")  # stale bytes must not even be parsed
    output = prepare_case_materials(case_dir)
    assert "survey" not in output
    assert snapshot.read_bytes() == b"{not json"
    receipt["inventory_fingerprint"] = "a" * 64
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    assert prepare_case_materials(case_dir)["survey"] == {
        "status": "blocked", "reason": "survey_snapshot_undeclared"}
    assert snapshot.read_bytes() == b"{not json"


def test_blocked_gate_receipt_survives_projection_as_explicit_blocked(tmp_path: Path) -> None:
    # Real CLI gate G9: the survey's established host hits the excluded
    # candidate's parent, so the gate is BLOCKED while persisting the exact
    # bound survey digest.  Preparation must keep that BLOCKED verdict
    # explicit instead of reporting a plain bound survey under
    # review_required.
    case_dir, _, survey = _case(tmp_path, captures=2)
    survey["status"] = "partial"
    survey["capture_bindings"][0]["capture_window"] = "w1"
    survey["capture_bindings"][1]["capture_window"] = "w2"
    survey["endpoints"] = [{"ip": "100.64.1.1:443", "observations": [
        {"state": "established", "capture_window": "w1"},
        {"state": "established_then_reset", "capture_window": "w1"},
        {"state": "reset"},
    ]}]
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, survey))]) == 1
    receipt = json.loads((case_dir / "phase2/gate-receipt.json").read_text(encoding="utf-8"))
    assert receipt["result"] == "BLOCKED"
    output = prepare_case_materials(case_dir)
    assert output["state"] == "blocked"
    projected = output["survey"]
    assert projected["status"] == "bound" and projected["gate_result"] == "BLOCKED"
    assert projected["survey_sha256"] == receipt["survey_sha256"]
    # Row provenance survives the BLOCKED projection one for one.
    assert [row["row_ref"] for row in projected["connections"]] == [
        "endpoints[0].observations[1]", "endpoints[0].observations[2]"]
    assert projected["state_counts"] == {"established_then_reset": 1, "reset": 1}
    digest = survey["capture_bindings"][0]["sha256"]
    assert projected["connections"][0]["capture_window_ref"] == {
        "binding": "capture_bindings[0]", "capture_sha256": digest}
    assert projected["connections"][1]["capture_window_ref"] is None
    assert "100.64.1.1" not in json.dumps(output)


def test_blocked_receipt_without_survey_supersedes_retained_snapshot(tmp_path: Path, capsys) -> None:
    case_dir, _, survey = _case(tmp_path)
    survey["status"] = "partial"
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, survey))]) == 0
    snapshot = case_dir / "phase2/survey.json"
    snapshot.write_bytes(b"{not json")  # retained older bytes must not be parsed
    # Stale inventory fingerprint in the materialized coverage triggers G3; decisions stay intact.
    coverage_path = case_dir / "phase2/coverage.json"
    coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
    assert "inventory_fingerprint" in coverage and "decisions_sha256" in coverage
    coverage["inventory_fingerprint"] = "0" * 64
    coverage_path.write_text(json.dumps(coverage), encoding="utf-8")
    capsys.readouterr()
    assert main(["gate", "--case-dir", str(case_dir)]) == 1
    assert "G3" in capsys.readouterr().err
    receipt = json.loads((case_dir / "phase2/gate-receipt.json").read_text(encoding="utf-8"))
    assert receipt["result"] == "BLOCKED"
    assert "survey_sha256" not in receipt and "survey_assessment" not in receipt
    output = prepare_case_materials(case_dir)
    assert output["state"] == "blocked"
    assert output["survey"] == {"status": "not_supplied", "gate_result": "BLOCKED"}
    assert snapshot.read_bytes() == b"{not json"


@pytest.mark.parametrize("result", ["pass", "UNKNOWN", 1, None])
def test_unrecognized_receipt_result_fails_closed(tmp_path: Path, result: object) -> None:
    case_dir, _, survey = _case(tmp_path)
    survey["status"] = "partial"
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, survey))]) == 0
    receipt_path = case_dir / "phase2/gate-receipt.json"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    if result is None:
        del receipt["result"]
    else:
        receipt["result"] = result
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    output = prepare_case_materials(case_dir)
    assert output["state"] == "blocked"
    assert output["survey"] == {"status": "blocked", "reason": "survey_receipt_invalid"}


def test_preparation_rejects_linked_survey_snapshot(tmp_path: Path) -> None:
    case_dir, _, survey = _case(tmp_path)
    survey["status"] = "partial"
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, survey))]) == 0
    snapshot = case_dir / "phase2/survey.json"
    outside = tmp_path / "outside-survey.json"
    outside.write_bytes(snapshot.read_bytes())
    snapshot.unlink()
    try:
        snapshot.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable")
    output = prepare_case_materials(case_dir)
    assert output["survey"] == {"status": "blocked", "reason": "survey_location_unsafe"}


def test_ambiguous_binding_label_is_never_a_verified_window(tmp_path: Path) -> None:
    case_dir, _, survey = _case(tmp_path, captures=2)
    for binding in survey["capture_bindings"]:
        binding["capture_window"] = "w1"
    survey["endpoints"] = [{"ip": "100.64.1.1", "observations": [{"state": "reset", "capture_window": "w1"}]}]
    assessed = load_survey(_write(tmp_path, survey), inventory=build_inventory(case_dir), case_dir=case_dir)
    assert assessed.window_ref("w1") is None
    assert assessed.connections[0].capture_window == "w1"


def test_complete_survey_with_unknown_row_is_partial_and_keeps_g10(tmp_path: Path, capsys) -> None:
    case_dir, _, survey = _case(tmp_path)
    survey["capture_bindings"][0]["capture_window"] = "w1"
    survey["endpoints"] = [{"ip": "198.51.100.9:443", "observations": [
        {"state": "unknown", "capture_window": "w1"}, {"state": "reset", "capture_window": "w1"},
    ]}]
    capsys.readouterr()
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, survey))]) == 0
    output = capsys.readouterr().out
    assert "HONEST_GAP[G10]" in output
    assert "未完整绑定" not in output
    assert "覆盖完整性尚未确认" in output
    receipt = json.loads((case_dir / "phase2/gate-receipt.json").read_text(encoding="utf-8"))
    assert receipt["survey_assessment"] == "partial"
    assessed = load_survey(_write(tmp_path, survey), inventory=build_inventory(case_dir), case_dir=case_dir)
    assert assessed.assessment == "partial" and not assessed.established_hosts
    assert [(c.location, c.state) for c in assessed.connections] == [
        ("endpoints[0].observations[0]", "unknown"), ("endpoints[0].observations[1]", "reset")]
    projected = prepare_case_materials(case_dir)["survey"]
    assert all(row["capture_window_verified"] for row in projected["connections"])
    assert [row["row_ref"] for row in projected["connections"]] == [
        "endpoints[0].observations[0]", "endpoints[0].observations[1]"]


def test_complete_survey_with_supported_rows_stays_complete(tmp_path: Path, capsys) -> None:
    case_dir, _, survey = _case(tmp_path)
    survey["endpoints"] = [{"ip": "198.51.100.9:443", "observations": [
        {"state": "reset"}, {"state": "syn_only"},
    ]}]
    capsys.readouterr()
    assert main(["gate", "--case-dir", str(case_dir), "--survey", str(_write(tmp_path, survey))]) == 0
    assert "HONEST_GAP[G10]" not in capsys.readouterr().out
    receipt = json.loads((case_dir / "phase2/gate-receipt.json").read_text(encoding="utf-8"))
    assert receipt["survey_assessment"] == "complete"


def test_triage_rerun_accepts_legacy_inventory_with_duplicate_evidence(tmp_path: Path) -> None:
    from fxapk.commands.phase2 import _inventory_previous_sha256
    from fxapk.core.phase2.chain import chain_link

    case = tmp_path / "case"
    write_verified_package(case, "pkg", findings=[
        _finding([_ev("ev-a", file="a.java"), _ev("ev-a", file="a2.java")]),
    ])
    inventory = build_inventory(case)
    assert not inventory.issues
    assert len(inventory.candidates[0].evidence_locations) == 2
    legacy_rows = [{k: v for k, v in vars(c).items() if k != "evidence_locations"}
                   for c in inventory.candidates]
    legacy_body = {
        "schema_version": "1.0", "case_id": inventory.case_id,
        "fingerprint": inventory.fingerprint,
        "packages": [vars(p) for p in inventory.packages],
        "candidates": legacy_rows, "issues": [],
        "stats": {"package_count": 1, "candidate_count": 1, "blocker_count": 0},
    }
    envelope = chain_link("inventory", legacy_body,
                          previous_sha256=_inventory_previous_sha256(case, inventory))
    inventory_path = case / "phase2/inventory.json"
    inventory_path.parent.mkdir(parents=True, exist_ok=True)
    legacy_bytes = (json.dumps(envelope, ensure_ascii=False, indent=1) + "\n").encode("utf-8")
    inventory_path.write_bytes(legacy_bytes)
    assert main(["triage", "--case-dir", str(case)]) == 0
    assert main(["triage", "--case-dir", str(case)]) == 0
    assert inventory_path.read_bytes() == legacy_bytes
    # Genuine content change still fails closed.
    changed = json.loads(legacy_bytes)
    changed["candidates"][0]["display_value"] = "tampered"
    inventory_path.write_text(json.dumps(changed, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    assert main(["triage", "--case-dir", str(case)]) != 0

"""Adversarial checks for the shared, scope-aware closure projection."""

from __future__ import annotations

from copy import deepcopy
import json

import pytest

from fxapk.core.case_package import (
    CasePackageError,
    CasePackageErrorCode,
    create_case_package,
    project_case_status,
    verify_case_package,
)
from fxapk.core.closure.gates import evaluate_closure
from fxapk.core.evidence_scope import project_serialized_closure
from fxapk.core.report_io import report_from_dict
from fxapk.report.digest import build_digest


def _report(
    *,
    scope: str | None = "case_evidence",
    evidence_on: str = "lead",
    targets: list[dict[str, str]] | None = None,
) -> dict:
    evidence = {
        "source": "runtime-pcap",
        "location": "capture.pcap",
        "snippet": "synthetic",
    }
    if scope is not None:
        evidence["scope"] = scope
    target_list = (
        targets
        if targets is not None
        else [{"kind": "domain", "value": "backend.example"}]
    )
    lead_refs = [evidence] if evidence_on == "lead" else []
    endpoint_refs = [evidence] if evidence_on == "endpoint" else []
    return {
        "schema_version": "1.2",
        "package_name": "com.example.synthetic",
        "analysis_status": "complete",
        "meta": {
            "sample_sha256": "a" * 64,
            "tool_version": "1.5.4",
            "ruleset_digest": "b" * 16,
            "closure": {
                "schema_version": "1.0",
                "status": "complete",
                "targets": target_list,
                "gaps": [],
                "next_actions": [],
            },
        },
        "leads": [
            {
                "category": "DOMAIN",
                "value": "backend.example",
                "advice": "建议调证",
                "source_refs": lead_refs,
            }
        ],
        "endpoints": [
            {
                "kind": "domain",
                "value": "backend.example",
                "evidences": endpoint_refs,
            }
        ],
    }


@pytest.mark.parametrize(
    "scope", ["batch_reference", "legacy_unspecified", None, "bad", " case_evidence "]
)
def test_complete_closure_downgrades_when_target_has_no_direct_case_evidence(
    scope: str | None,
) -> None:
    payload = _report(scope=scope)
    before = deepcopy(payload)

    closure = project_serialized_closure(payload)

    assert payload == before
    assert closure["status"] == "partial"
    assert "backend.example" in " ".join(closure["gaps"])
    assert closure["next_actions"]


@pytest.mark.parametrize("evidence_on", ["lead", "endpoint"])
def test_complete_closure_stays_complete_with_matching_direct_evidence(
    evidence_on: str,
) -> None:
    payload = _report(evidence_on=evidence_on)

    closure = project_serialized_closure(payload)

    assert closure["status"] == "complete"
    assert closure["gaps"] == []


def test_complete_closure_with_mixed_target_support_downgrades_to_partial() -> None:
    payload = _report(
        targets=[
            {"kind": "domain", "value": "backend.example"},
            {"kind": "ip", "value": "192.0.2.44"},
        ]
    )

    closure = project_serialized_closure(payload)

    assert closure["status"] == "partial"
    assert "192.0.2.44" in " ".join(closure["gaps"])


@pytest.mark.parametrize("field", ["endpoint", "lead"])
def test_malformed_whitespace_network_kind_cannot_qualify_closure(field: str) -> None:
    payload = _report(scope="case_evidence", evidence_on=field)
    if field == "endpoint":
        payload["endpoints"][0]["kind"] = " domain "
    else:
        payload["leads"][0]["category"] = " DOMAIN "

    closure = project_serialized_closure(payload)

    assert closure["status"] == "partial"


def test_whitespace_complete_status_cannot_bypass_scope_projection() -> None:
    payload = _report(scope="batch_reference")
    payload["meta"]["closure"]["status"] = " complete "

    closure = project_serialized_closure(payload)

    assert closure["status"] == "partial"


@pytest.mark.parametrize("targets", [None, [], "bad"])
def test_complete_closure_without_valid_target_inventory_fails(targets: object) -> None:
    payload = _report()
    if targets is None:
        payload["meta"]["closure"].pop("targets")
    else:
        payload["meta"]["closure"]["targets"] = targets

    closure = project_serialized_closure(payload)

    assert closure["status"] == "failed"
    assert closure["gaps"]
    assert closure["next_actions"]


def test_non_complete_closure_is_never_upgraded_and_input_is_unchanged() -> None:
    payload = _report(scope="case_evidence")
    payload["meta"]["closure"]["status"] = "partial"
    before = deepcopy(payload)

    closure = project_serialized_closure(payload)

    assert payload == before
    assert closure == before["meta"]["closure"]


def test_typed_load_digest_and_bare_status_share_safe_closure_projection(tmp_path) -> None:  # noqa: ANN001
    payload = _report(scope="batch_reference")
    typed = report_from_dict(payload)
    digest = build_digest(payload, redact=False)
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    assert typed.meta["closure"]["status"] == "partial"
    assert digest["closure"]["status"] == "partial"
    assert project_case_status(report_path)["closure"] == "partial"


def test_phase1_package_strictly_rejects_raw_complete_claim_that_projection_downgrades(
    tmp_path,
) -> None:  # noqa: ANN001
    payload = _report(scope="batch_reference")
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    manifest = tmp_path / "case-package.json"

    with pytest.raises(CasePackageError, match="complete closure"):
        create_case_package(
            report_path,
            manifest,
            case_id="case-001",
            producer="analyst-a",
        )

    assert not manifest.exists()


@pytest.mark.parametrize("evidence_on", ["lead", "endpoint"])
def test_saved_complete_cannot_hide_a_producer_gap(tmp_path, evidence_on: str) -> None:
    payload = _report(evidence_on=evidence_on)
    target = {**payload["meta"]["closure"]["targets"][0], "status": "complete"}
    produced = evaluate_closure(
        report_from_dict(payload), [target], require_dynamic=False,
        target_selection={"truncated": 1},
    )
    assert produced["status"] == "partial" and produced["gaps"]
    payload["meta"]["closure"] = {**produced, "status": "complete"}
    before = deepcopy(payload)
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    assert project_serialized_closure(payload) == produced
    assert report_from_dict(payload).meta["closure"] == produced
    assert build_digest(payload)["closure"]["status"] == "partial"
    assert project_case_status(path)["closure"] == "partial"
    assert payload == before
    assert project_serialized_closure({"meta": {"closure": produced}}) == produced


@pytest.mark.parametrize("legacy", [True, False])
def test_warning_without_closure_gap_does_not_block_complete(tmp_path, legacy: bool) -> None:
    payload = _report()
    closure = payload["meta"]["closure"]
    closure["checks"] = [{"id": "evidence_visibility", "status": "warn"}]
    if legacy:
        closure.pop("gaps")
    assert project_serialized_closure(payload) == closure
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    manifest = tmp_path / "case-package.json"
    create_case_package(path, manifest, case_id="case-001", producer="analyst-a")
    assert verify_case_package(manifest)["status"] == "verified"


@pytest.mark.parametrize("gaps", [
    None, True, False, 0, "private-gap-marker", {"private-gap-marker": True},
    [1, None, True], [["private-gap-marker"]], ["", "  "],
    ["valid gap", {"private-gap-marker": True}, False],
])
def test_malformed_saved_gaps_are_opaque_and_idempotent(gaps: object) -> None:
    payload = _report()
    payload["meta"]["closure"]["gaps"] = gaps
    before = deepcopy(payload)
    projected = project_serialized_closure(payload)
    assert projected["status"] == "partial"
    expected = ["valid gap"] if isinstance(gaps, list) and "valid gap" in gaps else []
    assert projected["gaps"] == [*expected, "闭环缺口记录格式无效，不能确认完整"]
    assert build_digest(payload)["closure"]["gaps"] == projected["gaps"]
    encoded = json.dumps(projected, ensure_ascii=False).encode()
    again = project_serialized_closure({"meta": {"closure": json.loads(encoded)}})
    assert json.dumps(again, ensure_ascii=False).encode() == encoded
    assert payload == before


@pytest.mark.parametrize("gaps", [True, {"private-gap-marker": 1}, [{"private-gap-marker": 1}]])
def test_invalid_complete_gaps_render_without_raw_objects(gaps: object) -> None:
    from fxapk.report.html import render_to_string

    payload = _report()
    payload["meta"]["closure"]["gaps"] = gaps
    typed = report_from_dict(payload)
    assert typed.meta["closure"]["status"] == "partial"
    html = render_to_string(typed)
    assert "闭环缺口记录格式无效，不能确认完整" in html
    assert "private-gap-marker" not in html


@pytest.mark.parametrize("status", ["partial", "failed", "not_run"])
def test_non_complete_legacy_gap_shape_is_untouched(status: str) -> None:
    payload = _report()
    payload["meta"]["closure"].update(status=status, gaps=None)
    assert project_serialized_closure(payload) == payload["meta"]["closure"]


@pytest.mark.parametrize("gaps", [["private-gap-marker"], [{"private-gap-marker": True}], None])
@pytest.mark.parametrize("case, expected", [
    ("empty", "closure_targets_empty"),
    ("missing_contact", "closure_target_lacks_evidence"),
    ("gap_only", "closure_gaps_conflict"),
])
def test_raw_gap_conflict_preserves_stronger_rejections(
    tmp_path, case: str, expected: str, gaps: object,
) -> None:
    payload = _report(scope="batch_reference" if case == "missing_contact" else "case_evidence")
    closure = payload["meta"]["closure"]
    closure.update(status=" complete ", gaps=gaps)
    if case == "empty":
        closure["targets"] = []
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    manifest = tmp_path / "case-package.json"
    if gaps != ["private-gap-marker"]:
        assert "private-gap-marker" not in json.dumps(project_serialized_closure(payload))
    with pytest.raises(CasePackageError) as exc:
        create_case_package(path, manifest, case_id="case-001", producer="analyst-a")
    assert exc.value.code is CasePackageErrorCode(expected)
    assert "private-gap-marker" not in exc.value.public_message
    assert not manifest.exists()


@pytest.mark.parametrize("gap_only", [False, True])
def test_verifier_rejects_forged_package_even_when_snapshot_matches_projection(
    tmp_path, gap_only: bool,
) -> None:  # noqa: ANN001
    payload = _report(scope="case_evidence")
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    manifest = tmp_path / "case-package.json"
    create_case_package(
        report_path,
        manifest,
        case_id="case-001",
        producer="analyst-a",
    )

    if gap_only:
        payload["meta"]["closure"]["gaps"] = ["private-gap-marker"]
    else:
        payload = _report(scope="batch_reference")
    report_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    manifest_payload = json.loads(manifest.read_text(encoding="utf-8"))
    manifest_payload["closure_snapshot"] = "partial"
    # Rebind all byte hashes: rejection must come from the raw claim itself.
    import hashlib

    raw = report_path.read_bytes()
    manifest_payload["artifacts"][0]["size"] = len(raw)
    manifest_payload["artifacts"][0]["sha256"] = hashlib.sha256(raw).hexdigest()
    body = {
        key: value for key, value in manifest_payload.items() if key != "package_id"
    }
    manifest_payload["package_id"] = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    manifest.write_text(json.dumps(manifest_payload, ensure_ascii=False), encoding="utf-8")

    result = verify_case_package(manifest)

    assert result["status"] == "failed"
    assert any("complete closure" in issue for issue in result["issues"])
    if gap_only:
        assert result["issues"] == ["complete closure conflicts with recorded gaps"]

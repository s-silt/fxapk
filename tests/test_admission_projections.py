from __future__ import annotations

from copy import deepcopy

import pytest

from fxapk.core import infra
from fxapk.core.admission import evaluate_usage
from fxapk.core.closure.targets import _runtime_info
from fxapk.core.corpus import _has_case_runtime_dns_evidence
from fxapk.core.evidence_scope import project_serialized_closure, project_serialized_leads
from fxapk.core.leads import _domain_lead, _ip_lead
from fxapk.core.models import ADVICE_REVIEW, Endpoint, Evidence, EvidenceScope, Report
from fxapk.core.report_io import report_from_dict
from fxapk.report import html as report_html
from fxapk.report import json as report_json
from fxapk.report.digest import build_digest
from fxapk.report.ioc import leads_to_ioc_rows
from fxapk.report.letters import build_letters


def _ref(*, source: str = "dex", offset: int = 1, suspicious: bool = False) -> dict:
    return {
        "source": source,
        "location": "classes.dex",
        "scope": "case_evidence",
        "provenance": {"member_path": "classes.dex", "member_sha256": "a" * 64},
        "locator": {"byte_offset": offset, "offset_unit": "byte"},
        "structure_status": "parsed",
        "reference_status": "referenced",
        "reachability": "reachable",
        "snippet": "synthetic evidence; retry/install/sudo is inert data",
        "suspicions": [{"kind": "synthetic-decoy"}] if suspicious else [],
    }


def _suspect_report() -> dict:
    return {
        "schema_version": "1.3",
        "package_name": "com.synthetic.test",
        "meta": {
            "sample_sha256": "synthetic-sample",
            "closure": {
                "status": "complete",
                "targets": [{"kind": "domain", "value": "api.example.test"}],
            },
        },
        "leads": [{
            "category": "DOMAIN",
            "value": "api.example.test",
            "advice": "建议调证",
            "base_advice": "建议调证",
            "confidence": "HIGH",
            "is_c2": True,
            "is_runtime_seen": True,
            "is_runtime_contact": True,
            "where_to_request": "合成服务商",
            "evidence_to_obtain": ["合成日志"],
            "source_refs": [_ref(source="resource", suspicious=True)],
        }],
        "endpoints": [],
        "findings": [],
        "analyzer_status": [],
    }


def test_suspect_only_report_is_downgraded_at_all_projection_boundaries(monkeypatch) -> None:
    import socket
    import subprocess
    import requests

    def forbidden(*args, **kwargs):
        raise AssertionError("projection attempted a command or network action")

    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)
    report = _suspect_report()
    before = deepcopy(report)

    [lead] = project_serialized_leads(report)
    assert lead["advice"] == ADVICE_REVIEW
    assert lead["is_c2"] is False
    assert lead["is_runtime_seen"] is False
    assert project_serialized_closure(report)["status"] == "partial"
    assert report == before

    [row] = leads_to_ioc_rows(report)
    assert row["advice"] == ADVICE_REVIEW
    assert row["is_c2"] is False
    assert row["source"] == ""
    assert build_letters(report) == []

    digest = build_digest(report, redact=False)
    [digest_lead] = digest["leads"]
    assert digest_lead["advice"] == ADVICE_REVIEW
    assert digest_lead["model_summary_admission"]["state"] == "review"

    typed = report_from_dict(report)
    rendered = report_html.render_to_string(typed)
    assert "api.example.test" in rendered
    assert typed.leads[0].is_runtime_seen is False
    assert typed.leads[0].advice == ADVICE_REVIEW
    assert "evidence_admission" in typed.leads[0].downgrades
    closure_section = rendered.partition('<section id="case-closure">')[2].partition("</section>")[0]
    assert "partial" in closure_section
    assert "complete" not in closure_section
    assert report == before


def test_html_lead_uses_admitted_matching_endpoint_contact_evidence() -> None:
    report = _suspect_report()
    rejected = _ref(source="runtime-pcap", offset=1, suspicious=True)
    rejected["location"] = "rejected-lead"
    accepted = _ref(source="runtime-pcap", offset=2)
    accepted["location"] = "accepted-endpoint"
    report["leads"][0]["source_refs"] = [rejected]
    report["endpoints"] = [{
        "kind": "domain",
        "value": "API.EXAMPLE.TEST",
        "evidences": [accepted],
    }]
    before = deepcopy(report)

    [serialized] = project_serialized_leads(report)
    typed = report_from_dict(deepcopy(report))
    typed_before = report_json.to_dict(typed)
    rendered = report_html.render_to_string(typed)

    assert serialized["is_runtime_seen"] is True
    assert serialized["is_runtime_contact"] is True
    assert [ref["location"] for ref in serialized["source_refs"]] == ["accepted-endpoint"]
    assert [ref.location for ref in typed.leads[0].source_refs] == ["rejected-lead"]
    assert typed.leads[0].is_runtime_seen is False
    assert typed.leads[0].is_runtime_contact is False
    assert "accepted-endpoint" in rendered
    assert "rejected-lead" not in rendered
    assert "🎯 实连已观测" in rendered
    assert report == before
    assert report_json.to_dict(typed) == typed_before


@pytest.mark.parametrize("declared_status", ["complete", " complete "])
def test_cached_complete_closure_requires_admitted_contact_per_target(declared_status: str) -> None:
    report = {
        "meta": {
            "closure": {
                "status": declared_status,
                "targets": [{"kind": "domain", "value": "api.example.test"}],
            },
        },
        "leads": [],
        "endpoints": [{
            "kind": "domain",
            "value": "api.example.test",
            "evidences": [
                _ref(source="dex", offset=1),
                _ref(source="runtime-pcap", offset=2, suspicious=True),
            ],
        }],
    }
    def assert_display(status: str) -> None:
        assert build_digest(report)["closure"]["status"] == status
        html = report_html.render_to_string(report_from_dict(report))
        section = html.partition('<section id="case-closure">')[2].partition("</section>")[0]
        assert f">{status}</div>" in section

    before = deepcopy(report)

    assert project_serialized_closure(report)["status"] == "partial"
    assert_display("partial")
    assert report == before

    report["endpoints"][0]["evidences"][1] = _ref(source="runtime-pcap", offset=2)
    accepted_before = deepcopy(report)
    assert project_serialized_closure(report)["status"] == "complete"
    assert_display("complete")
    assert report == accepted_before


def test_mixed_strength_keeps_raw_refs_but_cites_only_allowed_occurrences() -> None:
    strong = _ref(offset=1)
    weak = _ref(source="resource", offset=2, suspicious=True)
    strong["location"] = "allowed-occurrence-marker"
    weak["location"] = "rejected-occurrence-marker"
    report = _suspect_report()
    report["leads"][0]["source_refs"] = [strong, weak]

    [projected] = project_serialized_leads(report)
    assert len(report["leads"][0]["source_refs"]) == 2
    assert projected["source_refs"] == [strong]
    raw_json = report_json.to_dict(report_from_dict(deepcopy(report)))
    assert len(raw_json["leads"][0]["source_refs"]) == 2
    rendered = report_html.render_to_string(report_from_dict(deepcopy(report)))
    assert "allowed-occurrence-marker" in rendered
    assert "rejected-occurrence-marker" not in rendered
    decision = evaluate_usage([strong, weak], "lead_priority")
    assert decision["supporting_occurrence_ids"]
    assert len(decision["supporting_occurrence_ids"]) == 1
    [row] = leads_to_ioc_rows(report)
    assert row["source"] == "dex:allowed-occurrence-marker"


def test_static_asset_and_derived_native_observations_do_not_become_runtime_or_relations() -> None:
    embedded_asset = {
        **_ref(source="resource", suspicious=False),
        "location": "assets/fake-manifest.xml",
        "snippet": "<manifest><application>mapping JNI native</application></manifest>",
        "reference_status": "unknown",
    }
    derived_native = {
        **_ref(source="derived-native"),
        "provenance": {"extractor": "synthetic"},
        "locator": {"byte_offset": 9, "offset_unit": "byte"},
    }

    assert evaluate_usage([embedded_asset], "corpus_relation")["state"] == "review"
    assert evaluate_usage([derived_native], "corpus_relation")["state"] == "review"
    assert evaluate_usage([derived_native], "lead_priority")["state"] == "review"
    assert evaluate_usage([embedded_asset], "corpus_relation")["establishes_business_ownership"] is False


def test_asc_receipt_evidence_roundtrips_without_runtime_promotion() -> None:
    receipt = Evidence(
        source="asc",
        location="classes.dex",
        snippet="receipt-backed synthetic string",
        scope=EvidenceScope.CASE_EVIDENCE,
        provenance={"extractor": "asc-receipt-v1", "receipt_id": "synthetic-receipt"},
        locator={"byte_offset": 44, "offset_unit": "byte"},
        structure_status="parsed",
        reference_status="referenced",
        reachability="unknown",
    )
    report = Report(
        package_name="com.synthetic.test",
        meta={},
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    encoded = report_json.to_dict(report)
    encoded["leads"] = [{
        "category": "DOMAIN",
        "value": "receipt.example.test",
        "advice": "建议调证",
        "source_refs": [report_json._to_jsonable(receipt)],
    }]
    roundtrip = report_json.to_dict(report_from_dict(encoded))
    ref = roundtrip["leads"][0]["source_refs"][0]
    assert ref["provenance"]["receipt_id"] == "synthetic-receipt"
    assert ref["locator"]["byte_offset"] == 44
    assert evaluate_usage([ref], "model_summary")["state"] == "allowed"
    assert evaluate_usage([_ref(source="derived-native")], "lead_priority")["state"] == "review"
    native_lead = report_from_dict({
        "leads": [{
            "category": "DOMAIN",
            "value": "native.example.test",
            "source_refs": [{
                "source": "derived-native",
                "location": "native-recovery:synthetic",
                "scope": "case_evidence",
            }],
        }]
    }).leads[0]
    assert native_lead.is_runtime_seen is False
    assert native_lead.is_runtime_contact is False


def test_rejected_runtime_copy_cannot_launder_static_candidate(monkeypatch) -> None:
    static = Evidence(
        source="dex",
        location="classes.dex",
        snippet="static-only context",
        provenance={"member_sha256": "a" * 64, "member_path": "classes.dex"},
        locator={"byte_offset": 3, "offset_unit": "byte"},
        structure_status="parsed",
        reference_status="referenced",
        reachability="reachable",
    )
    suspect_runtime = Evidence(
        source="runtime-pcap",
        location="capture::entry",
        snippet="198.51.100.18:443 runtime address",
        provenance={"member_sha256": "b" * 64, "member_path": "capture.pcap"},
        locator={"packet_index": 1},
        suspicions=[{"kind": "synthetic_fixture"}],
    )
    endpoint = Endpoint(
        value="203.0.113.18",
        kind="ip",
        evidences=[static, suspect_runtime],
        enrichment={
            "tier": infra.TIER_LIBRARY_FILE,
            "runtime": {
                "target_attributed": True,
                "selected_observation_ref": "capture",
                "selected_evidence_refs": ["capture::entry"],
                "payload": {"synthetic": "runtime"},
            },
        },
    )
    original_evidences = list(endpoint.evidences)

    assert _runtime_info(endpoint)["observed"] is False
    assert endpoint.evidences == original_evidences

    monkeypatch.setattr(
        infra, "classify_domain",
        lambda _value: (infra.ADVICE_INVESTIGATE, "synthetic"),
    )
    monkeypatch.setattr(infra, "effective_advice", lambda *_args: infra.ADVICE_REVIEW)
    domain = Endpoint(
        value="service.example.test",
        kind="domain",
        evidences=[static, suspect_runtime],
        enrichment={"tier": infra.TIER_LIBRARY_FILE},
    )
    domain_lead = _domain_lead(domain, online=False)
    assert domain_lead.advice == infra.ADVICE_REVIEW
    assert domain_lead.source_refs == [static, suspect_runtime]

    classifier_args = {}

    def classify_ip(_value, **kwargs):
        classifier_args.update(
            context=kwargs["context"],
            runtime_observed=kwargs["runtime_observed"],
        )
        return infra.ADVICE_INVESTIGATE, "synthetic"

    monkeypatch.setattr(infra, "classify_ip", classify_ip)
    ip_lead = _ip_lead(endpoint, online=False)
    assert classifier_args == {
        "context": "static-only context",
        "runtime_observed": False,
    }
    assert ip_lead.source_refs == [static, suspect_runtime]

    serialized = {
        "evidences": [
            {
                "source": "dex",
                "location": "classes.dex",
                "scope": "case_evidence",
                "provenance": {"member_sha256": "a" * 64},
                "locator": {"byte_offset": 3},
                "structure_status": "parsed",
                "reference_status": "referenced",
            },
            {
                "source": "runtime-pcap",
                "location": "pcap-dns",
                "scope": "case_evidence",
                "provenance": {"member_sha256": "b" * 64},
                "locator": {"packet_index": 1},
                "suspicions": [{"kind": "synthetic_fixture"}],
            },
        ]
    }
    assert _has_case_runtime_dns_evidence(serialized) is False
    assert len(serialized["evidences"]) == 2


def test_downstream_closure_candidate_requires_verified_64hex_anchor() -> None:
    from fxapk.core.admission import evaluate_evidence
    from fxapk.core.models import OBSERVED_CONTACT_SOURCES

    digest = "a" * 64
    assert "origin-check" not in OBSERVED_CONTACT_SOURCES
    assert "subpoena-return" not in OBSERVED_CONTACT_SOURCES

    ok_origin = evaluate_evidence(
        Evidence(
            source="origin-check",
            location="origin-check.json#sha256=" + digest,
            scope=EvidenceScope.CASE_EVIDENCE,
            provenance={"verified": True, "check_id": digest},
        ),
        "closure_candidate",
    )
    assert ok_origin.state == "allowed"
    assert ok_origin.reason_codes == ("static_candidate_not_runtime",)

    ok_return = evaluate_evidence(
        Evidence(
            source="subpoena-return",
            location="subpoena_return:ret-1",
            scope=EvidenceScope.CASE_EVIDENCE,
            provenance={"verified": True, "return_id": "ret-1", "claims_sha256": digest},
        ),
        "closure_candidate",
    )
    assert ok_return.state == "allowed"

    bad_cases = [
        ("origin-check", {}),
        ("origin-check", {"verified": False, "check_id": digest}),
        ("origin-check", {"verified": "true", "check_id": digest}),
        ("origin-check", {"verified": True, "check_id": digest.upper()}),
        ("origin-check", {"verified": True, "check_id": digest + "\n"}),
        ("origin-check", {"verified": True, "claims_sha256": digest}),
        ("subpoena-return", {"verified": True, "check_id": digest}),
        ("subpoena-return", {"verified": True, "claims_sha256": "short"}),
    ]
    for src, prov in bad_cases:
        verdict = evaluate_evidence(
            Evidence(source=src, location="synthetic", scope=EvidenceScope.CASE_EVIDENCE, provenance=prov),
            "closure_candidate",
        )
        assert verdict.state == "review", (src, prov)
        assert "downstream_evidence_not_app_contact" in verdict.reason_codes


def test_closure_targets_cross_checks_origin_and_subpoena_ledgers(monkeypatch) -> None:
    from fxapk.core import subpoena_return as sr
    from fxapk.core.closure.targets import _select_targets_with_stats
    from fxapk.core.models import Confidence, Lead, LeadCategory

    cid = "b" * 64
    claims_sha = "c" * 64
    sample_sha = "d" * 64

    def _make_report(ep_ev: list[Evidence], lead_ev: list[Evidence], enr: dict, meta: dict) -> Report:
        return Report(
            package_name="com.synthetic.test",
            meta=meta,
            leads=[
                Lead(
                    category=LeadCategory.IP,
                    value="198.51.100.40",
                    confidence=Confidence.HIGH,
                    advice="建议调证",
                    base_advice="建议调证",
                    source_refs=lead_ev,
                )
            ],
            endpoints=[
                Endpoint(value="198.51.100.40", kind="ip", is_private=False, evidences=ep_ev, enrichment=enr)
            ],
            findings=[],
            analyzer_status=[],
        )

    origin_ev = Evidence(
        source="origin-check",
        location=f"origin-check.json#sha256={cid}",
        scope=EvidenceScope.CASE_EVIDENCE,
        provenance={"verified": True, "check_id": cid},
    )
    # 1) Forged origin-check absent from enrichment.origin_checks -> rejected on both lead and endpoint sides.
    for ep_list, lead_list in (([origin_ev], []), ([], [origin_ev])):
        sel, stats = _select_targets_with_stats(_make_report(ep_list, lead_list, {}, {}), 5)
        assert sel == []
        assert stats["admission_excluded"] == 1

    # 2) candidate_matched, explicit target=None, or target mismatch -> rejected.
    for row in (
        {"check_id": cid, "origin_status": "candidate_matched", "target": "198.51.100.40"},
        {"check_id": cid, "origin_status": "confirmed", "target": None},
        {"check_id": cid, "origin_status": "confirmed", "target": "203.0.113.99"},
    ):
        sel, stats = _select_targets_with_stats(
            _make_report([origin_ev], [origin_ev], {"origin_checks": [row]}, {}), 5
        )
        assert sel == []
        assert stats["admission_excluded"] == 1

    # 2b) Lead-only forged downstream case_evidence missing check_id -> admission_excluded, not scope_excluded.
    missing_digest_ev = Evidence(
        source="origin-check",
        location="origin-check.json#missing",
        scope=EvidenceScope.CASE_EVIDENCE,
        provenance={"verified": True},
    )
    sel, stats = _select_targets_with_stats(_make_report([], [missing_digest_ev], {}, {}), 5)
    assert sel == []
    assert stats["admission_excluded"] == 1
    assert "scope_excluded" not in stats

    # 3) Matching confirmed origin-check -> admitted.
    ok_row = {"check_id": cid, "origin_status": "confirmed", "target": "198.51.100.40"}
    sel, stats = _select_targets_with_stats(
        _make_report([], [origin_ev], {"origin_checks": [ok_row]}, {}), 5
    )
    assert [e.value for e in sel] == ["198.51.100.40"]
    assert stats["admission_excluded"] == 0

    # 4) Forged unsealed subpoena_return_chain -> rejected by real _verify_persisted_chain.
    ret_ev = Evidence(
        source="subpoena-return",
        location="subpoena_return:ret-1",
        scope=EvidenceScope.CASE_EVIDENCE,
        provenance={"verified": True, "return_id": "ret-1", "claims_sha256": claims_sha},
    )
    forged_meta = {
        "case_id": "case-1",
        "sample_sha256": sample_sha,
        "subpoena_return_chain": {
            "schema_version": sr.SCHEMA_VERSION,
            "returns": [{"return_id": "ret-1", "claims_sha256": claims_sha, "locally_verified": True}],
        },
    }
    sel, stats = _select_targets_with_stats(_make_report([], [ret_ev], {}, forged_meta), 5)
    assert sel == []
    assert stats["admission_excluded"] == 1

    # 5) Verified sealed subpoena-return node admits disclosed IP + sealed ips list only,
    #    never wrong return_id, unrelated IP, unmentioned ancestor, or unverified root bootstrap.
    captured_roots: list[set[tuple[str, str]]] = []
    child_sha = "e" * 64

    def _fake_verify(*_a, **kwargs):
        captured_roots.append(set(kwargs.get("root_targets") or ()))
        return [
            {
                "return_id": "ret-1",
                "claims_sha256": claims_sha,
                "locally_verified": True,
                "claims_bound": True,
                "independently_authenticated": True,
                "review_only": False,
                "parent_target": {"kind": "domain", "value": "edge.example.test"},
                "resolved_origin": {
                    "kind": "ip",
                    "value": "198.51.100.40",
                    "ips": ["198.51.100.40", "198.51.100.41"],
                },
            },
            {
                "return_id": "ret-2",
                "parent_return_id": "ret-1",
                "claims_sha256": child_sha,
                "locally_verified": True,
                "claims_bound": True,
                "independently_authenticated": True,
                "review_only": False,
                "parent_target": {"kind": "ip", "value": "198.51.100.40"},
                "resolved_origin": {"kind": "ip", "value": "198.51.100.42"},
            },
        ]

    monkeypatch.setattr(sr, "_verify_persisted_chain", _fake_verify)
    # 5a) Disclosed IP admitted, and subpoena-return/unverified origin-check excluded from root_targets.
    sel, stats = _select_targets_with_stats(_make_report([missing_digest_ev], [ret_ev], {}, forged_meta), 5)
    assert [e.value for e in sel] == ["198.51.100.40"]
    assert ("ip", "198.51.100.40") not in captured_roots[-1]

    # 5b) Additional IP in resolved_origin.ips is admitted.
    extra_ip_rep = _make_report([], [ret_ev], {}, forged_meta)
    extra_ip_rep.leads[0].value = "198.51.100.41"
    extra_ip_rep.endpoints[0].value = "198.51.100.41"
    sel, stats = _select_targets_with_stats(extra_ip_rep, 5)
    assert [e.value for e in sel] == ["198.51.100.41"]

    # 5c) Unmentioned hop-1 ancestor cannot borrow child return claims_sha256.
    child_ev = Evidence(
        source="subpoena-return",
        location="subpoena_return:ret-2",
        scope=EvidenceScope.CASE_EVIDENCE,
        provenance={"verified": True, "return_id": "ret-2", "claims_sha256": child_sha},
    )
    ancestor_rep = Report(
        package_name="com.synthetic.test",
        meta=forged_meta,
        leads=[
            Lead(
                category=LeadCategory.DOMAIN,
                value="edge.example.test",
                confidence=Confidence.HIGH,
                advice="建议调证",
                base_advice="建议调证",
                source_refs=[child_ev],
            )
        ],
        endpoints=[Endpoint(value="edge.example.test", kind="domain", is_private=False)],
        findings=[],
        analyzer_status=[],
    )
    sel, stats = _select_targets_with_stats(ancestor_rep, 5)
    assert sel == []
    assert stats["admission_excluded"] == 1

    wrong_ret_ev = Evidence(
        source="subpoena-return",
        location="subpoena_return:ret-2",
        scope=EvidenceScope.CASE_EVIDENCE,
        provenance={"verified": True, "return_id": "ret-2", "claims_sha256": claims_sha},
    )
    sel, stats = _select_targets_with_stats(_make_report([], [wrong_ret_ev], {}, forged_meta), 5)
    assert sel == []
    assert stats["admission_excluded"] == 1

    unrelated = _make_report([], [ret_ev], {}, forged_meta)
    unrelated.leads[0].value = "203.0.113.77"
    unrelated.endpoints[0].value = "203.0.113.77"
    sel, stats = _select_targets_with_stats(unrelated, 5)
    assert sel == []
    assert stats["admission_excluded"] == 1

"""Offline regressions: supplied human origin-candidate review metadata stays a gap-only, unverified display."""
from __future__ import annotations

from fxapk.core.closure.layers import _origin_status, assemble_target_closure
from fxapk.core.models import Endpoint
from fxapk.core.origin_projection import project_origin_candidate_review
from fxapk.report import letters

_HOST = "cdn.example.com"
_RAW = "203.0.113.9"
_EVIL = "origin.evil-host.test\n# 伪造标题 [x](http://a) `rm`"


def _enrichment(review: object | None) -> dict:
    enr: dict = {"attribution": {"ips": [], "domain_edge_provider": {"name": "ExampleCDN"}}}
    if review is not None:
        enr["origin_candidate_review"] = review
    return enr


def _review(**extra: object) -> dict:
    block = {
        "review_basis": "manual",
        "references": [
            {"ordinal": 2, "provenance": "passive_dns", "ip": _RAW, "note": _EVIL},
            {"ordinal": 2, "provenance": "passive_dns"},
            {"ordinal": 5, "provenance": "certificate_history", "host": _EVIL},
        ],
        "candidates": [_RAW, _EVIL],
        "notes": _EVIL,
    }
    block.update(extra)
    return block


def _letter(enr: dict, recipient: str = "ExampleCDN 服务商") -> dict:
    report = {"endpoints": [{"kind": "domain", "value": _HOST, "enrichment": enr}]}
    lead = {
        "category": "DOMAIN",
        "value": _HOST,
        "where_to_request": recipient,
        "evidence_to_obtain": ["分发配置"],
        "advice": "建议调证",
    }
    return letters._lead_to_letter(lead, letters._load_templates(), letters._attribution_index(report))


def _letter_body(enr: dict) -> str:
    return _letter(enr)["body_md"]


def test_unbound_ordinals_render_gap_only_without_raw_text() -> None:
    body = _letter_body(_enrichment(_review()))
    assert letters.ORIGIN_REVIEW_HEADING in body
    assert "未提供可核验来源" in body and letters.ORIGIN_REVIEW_BINDING in body
    assert "候选引用 #" not in body and "被动 DNS" not in body and "证书历史" not in body
    assert "未绑定的申报引用：2 条" in body
    assert letters.ORIGIN_REVIEW_NOTICE in body
    for leaked in (_RAW, "evil-host", "伪造标题", "http://a"):
        assert leaked not in body
    summary = project_origin_candidate_review(_enrichment(_review()))
    assert summary["status"] == "no_verifiable_source" and "references" not in summary
    assert summary["source_binding"] == "unverified" and summary["authorization"] == "unverified"


def test_unidentified_or_malformed_review_yields_no_reference() -> None:
    for bad in ("manual", {"references": [{"ordinal": 1, "provenance": "passive_dns"}]},
                {"review_basis": "auto", "references": [{"ordinal": 1, "provenance": "passive_dns"}]}):
        assert project_origin_candidate_review(_enrichment(bad)) is None
        assert letters.ORIGIN_REVIEW_HEADING not in _letter_body(_enrichment(bad))
    assert letters.ORIGIN_REVIEW_HEADING not in _letter_body(_enrichment(None))

    junk = {"review_basis": "authorized", "references": [
        {"ordinal": True, "provenance": "passive_dns"},
        {"ordinal": 0, "provenance": "passive_dns"},
        {"ordinal": 10_000, "provenance": "passive_dns"},
        {"ordinal": 3, "provenance": _EVIL},
        _RAW,
    ]}
    summary = project_origin_candidate_review(_enrichment(junk))
    assert summary is not None
    assert summary["unbound_reference_count"] == 0 and summary["status"] == "no_verifiable_source"
    body = _letter_body(_enrichment(junk))
    assert "未提供可核验来源" in body and "evil-host" not in body


def test_refs_are_capped() -> None:
    many = {"review_basis": "manual",
            "references": [{"ordinal": n, "provenance": "hosting_record"} for n in range(1, 30)]}
    summary = project_origin_candidate_review(_enrichment(many))
    assert summary is not None
    assert summary["unbound_reference_count"] == 8 and summary["truncated"] is True


def test_cdn_origin_gap_stays_missing_with_review() -> None:
    status = _origin_status(_enrichment(_review()))
    assert status["status"] == "missing"
    assert status["candidate_review"]["status"] == "no_verifiable_source"
    assert "evidence" not in status
    assert _RAW not in repr(status) and "evil-host" not in repr(status)


def test_confirmed_origin_logic_unchanged() -> None:
    enr = _enrichment(_review())
    enr["origin"] = {"ip": "198.51.100.1", "confirmed": True}
    status = _origin_status(enr)
    assert status["status"] != "missing"
    assert "candidate_review" not in status


def test_cached_counterfeit_review_in_attribution_is_dropped() -> None:
    fake = {"status": "unverified", "review_basis": "manual", "truncated": False,
            "references": [{"ordinal": n, "provenance": "passive_dns"} for n in range(1, 5000)]}
    enr = _enrichment(None)
    enr["attribution"]["origin_candidate_review"] = fake
    letter = _letter(enr)
    assert letters.ORIGIN_REVIEW_HEADING not in letter["body_md"]
    assert "origin_candidate_review" not in letter["attribution"]
    # A verified supplied block replaces (never merges with) the cached one.
    enr["origin_candidate_review"] = _review()
    letter = _letter(enr)
    assert letter["attribution"]["origin_candidate_review"] == project_origin_candidate_review(enr)
    assert "候选引用 #" not in letter["body_md"]


def test_mismatched_recipient_gets_no_review() -> None:
    for other in ("OtherCDN 服务商", "ExampleCDN 子公司", "某 ExampleCDN 代理", "ExampleCDNX"):
        letter = _letter(_enrichment(_review()), recipient=other)
        assert letters.ORIGIN_REVIEW_HEADING not in letter["body_md"]
        assert "origin_candidate_review" not in (letter["attribution"] or {})
    assert letters.ORIGIN_REVIEW_HEADING in _letter(_enrichment(_review()), recipient="examplecdn")["body_md"]


def _cloudfront_enrichment() -> dict:
    enr: dict = {"attribution": {"ips": [], "domain_edge_provider": {
        "name": "Amazon CloudFront", "request_target": "Amazon Web Services, Inc."}}}
    enr["origin_candidate_review"] = _review()
    return enr


def test_pipeline_recipient_forms_match_bound_provider_only() -> None:
    # Exact forms produced by core/leads.py _domain_lead / _ip_lead.
    ok = ("CDN / 分发服务商：Amazon Web Services, Inc.",
          "域名注册商：Example Registrar；CDN / 分发服务商候选：Amazon Web Services, Inc.",
          "CDN / 分发服务商：Amazon CloudFront")
    for recipient in ok:
        assert letters.ORIGIN_REVIEW_HEADING in _letter(_cloudfront_enrichment(), recipient)["body_md"]
    assert letters.ORIGIN_REVIEW_HEADING in _letter(
        _enrichment(_review()), "域名注册商：X；CDN / 分发服务商候选：ExampleCDN（需核实法定主体）")["body_md"]
    bad = ("CDN / 分发服务商：Amazon Web Services", "CDN / 分发服务商：Example Hosting Org",
           "CDN / 分发服务商候选：Amazon Web Services, Inc. 代理", "云厂商 / IDC：Amazon Web Services, Inc.",
           "Amazon Web Services, Inc.（需核实法定主体）")
    for recipient in bad:
        letter = _letter(_cloudfront_enrichment(), recipient)
        assert letters.ORIGIN_REVIEW_HEADING not in letter["body_md"]
        assert "origin_candidate_review" not in (letter["attribution"] or {})


def test_per_ip_edge_request_target_matches() -> None:
    enr: dict = {"attribution": {"ips": [{"ip": "198.51.100.4", "edge_provider": {
        "name": "ExampleCDN", "request_target": "Example CDN Ltd."}}]},
        "origin_candidate_review": _review()}
    assert letters.ORIGIN_REVIEW_HEADING in _letter(enr, "CDN / 分发服务商：Example CDN Ltd.")["body_md"]
    assert letters.ORIGIN_REVIEW_HEADING not in _letter(enr, "CDN / 分发服务商：Example CDN")["body_md"]


def test_empty_but_truncated_review_reports_truncation() -> None:
    junk = [{"ordinal": 0, "provenance": "passive_dns"}] * 200
    body = _letter_body(_enrichment({"review_basis": "manual", "references": junk}))
    assert "未提供可核验来源" in body and "截断" in body and "未绑定的申报引用" not in body


def test_multi_ip_parent_review_stays_on_parent_origin_only() -> None:
    child = {"attribution": {"ips": [{"ip": "198.51.100.4", "edge_provider": {"name": "ExampleCDN"}}]}}
    endpoint = Endpoint(value=_HOST, kind="domain", evidences=[], is_suspicious=True, enrichment={
        "resolved_ip_enrichment": {"198.51.100.4": child}, "origin_candidate_review": _review()})
    closure = assemble_target_closure(endpoint)
    assert closure["origin"]["status"] == "missing"
    assert closure["origin"]["candidate_review"]["status"] == "no_verifiable_source"
    assert closure["status"] != "complete" and "origin" in closure["gaps"]
    (target,) = closure["resolved_ip_targets"]
    assert "candidate_review" not in repr(target)
    assert "domain_edge_provider" not in repr(closure["layers"])
    assert _RAW not in repr(closure) and "evil-host" not in repr(closure)
    assert child == {"attribution": {"ips": [{"ip": "198.51.100.4", "edge_provider": {"name": "ExampleCDN"}}]}}


def test_input_scan_cap_truncates_truthfully() -> None:
    junk = [{"ordinal": 0, "provenance": "passive_dns"}] * 128
    late = junk + [{"ordinal": 7, "provenance": "hosting_record"}]
    summary = project_origin_candidate_review(_enrichment({"review_basis": "manual", "references": late}))
    assert summary is not None
    assert summary["unbound_reference_count"] == 0 and summary["truncated"] is True


def test_renderer_ignores_arbitrary_review_refs() -> None:
    review = {"review_basis": "manual", "unbound_reference_count": 10**9, "references": [
        {"ordinal": -3, "provenance": "passive_dns"},
        *({"ordinal": n, "provenance": "passive_dns"} for n in range(1, 500))]}
    lines = letters._render_origin_review({"origin_candidate_review": review})
    assert not any("候选引用 #" in ln or "#-3" in ln or "1000000000" in ln for ln in lines)
    assert letters.ORIGIN_REVIEW_GAP in lines


def test_confirmed_origin_letter_has_no_missing_origin_claim() -> None:
    enr = _enrichment(_review())
    enr["origin"] = {"ip": "198.51.100.1", "confirmed": True}
    body = _letter_body(enr)
    assert "源站仍缺失" not in body and "源站缺失" not in body
    assert _RAW not in body and "evil-host" not in body and "候选引用 #" not in body
    status = _origin_status(enr)
    assert status["status"] != "missing" and "candidate_review" not in status

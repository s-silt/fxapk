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

def test_notice_is_conditional_and_never_asserts_candidates() -> None:
    assert "被动" not in letters.ORIGIN_REVIEW_NOTICE
    assert "候选均" not in letters.ORIGIN_REVIEW_NOTICE
    assert "不表明存在或不存在" in letters.ORIGIN_REVIEW_NOTICE
    assert "独立核验" in letters.ORIGIN_REVIEW_NOTICE
    assert "不披露任何候选地址或主机名" in letters.ORIGIN_REVIEW_NOTICE


def test_basis_only_zero_refs_review_renders_neutral_gap() -> None:
    # 复核块有依据但 references 为空/全不合格：零引用也不得断言存在被动候选。
    for review in ({"review_basis": "manual"},
                   {"review_basis": "authorized", "references": []},
                   {"review_basis": "manual", "references": [{"ordinal": 0, "provenance": "passive_dns"}]}):
        summary = project_origin_candidate_review(_enrichment(review))
        assert summary is not None and summary["unbound_reference_count"] == 0
        body = _letter_body(_enrichment(review))
        assert letters.ORIGIN_REVIEW_HEADING in body
        assert letters.ORIGIN_REVIEW_NOTICE in body
        assert "被动" not in body and "候选均未经核验" not in body
        assert "未绑定的申报引用" not in body


def test_unverified_declared_provenance_labels_never_echoed() -> None:
    # 非被动性质的申报来源标签同样是自述元数据，既不回显标签也不断言其存在。
    for provenance in ("certificate_history", "hosting_record", "analyst_review"):
        review = {"review_basis": "manual",
                  "references": [{"ordinal": 1, "provenance": provenance}]}
        body = _letter_body(_enrichment(review))
        assert letters.ORIGIN_REVIEW_HEADING in body and "未绑定的申报引用：1 条" in body
        assert provenance not in body and "被动" not in body


def _shodan_edge_enrichment(review: object | None = None) -> dict:
    # 无 edge 归因、仅 Shodan org 画像命中 CDN 的既有分支（离线、无网络）。
    enr: dict = {"shodan": {"org": "Cloudflare"}}
    if review is not None:
        enr["origin_candidate_review"] = review
    return enr


def test_shodan_edge_only_branch_includes_sanitized_review() -> None:
    status = _origin_status(_shodan_edge_enrichment(_review()))
    assert status["status"] == "missing" and status["candidate_source"] == "shodan"
    assert status["edge_candidate"] == "Cloudflare" and "edge_provider" not in status
    assert status["candidate_review"]["status"] == "no_verifiable_source"
    assert status["candidate_review"]["source_binding"] == "unverified"
    assert status["candidate_review"]["unbound_reference_count"] == 2
    assert "evidence" not in status and "required" in status and status["required"] is True
    assert _RAW not in repr(status) and "evil-host" not in repr(status)


def test_shodan_edge_only_branch_without_review_unchanged() -> None:
    status = _origin_status(_shodan_edge_enrichment())
    assert status["status"] == "missing" and "candidate_review" not in status
    # 畸形复核块同样不得进入投影。
    bad = _shodan_edge_enrichment({"references": [{"ordinal": 1, "provenance": "passive_dns"}]})
    assert "candidate_review" not in _origin_status(bad)


def test_shodan_edge_closure_retains_no_origin_cannot_complete() -> None:
    endpoint = Endpoint(value="198.51.100.7", kind="ip", evidences=[], is_suspicious=True,
                        enrichment=_shodan_edge_enrichment(_review()))
    closure = assemble_target_closure(endpoint)
    assert closure["origin"]["status"] == "missing"
    assert closure["origin"]["candidate_review"]["status"] == "no_verifiable_source"
    assert closure["status"] != "complete" and "origin" in closure["gaps"]
    assert _RAW not in repr(closure) and "evil-host" not in repr(closure)


def test_confirmed_origin_notice_has_no_missing_origin_assertion() -> None:
    # confirmed 语义不变：确认源站的文书既无缺失断言，复核块也不在 origin 状态里。
    enr = _enrichment(_review())
    enr["origin"] = {"ip": "198.51.100.1", "confirmed": True}
    assert "candidate_review" not in _origin_status(enr)
    assert "缺失" not in letters.ORIGIN_REVIEW_NOTICE


def test_report_bound_candidate_review_projects_verified_status() -> None:
    meta_confirmed = {
        "origin_checks": [
            {
                "check_id": "chk-confirmed-1",
                "reference_host": "cdn.example.test",
                "target": "198.51.100.1",
                "origin_status": "confirmed",
            },
            {
                "check_id": "chk-cand-2",
                "reference_host": "cdn.example.test",
                "target": "198.51.100.2",
                "origin_status": "candidate_matched",
            },
        ]
    }
    enr_confirmed = _enrichment({
        "review_basis": "authorized",
        "references": [{"ordinal": 1, "provenance": "active_origin_check", "check_id": "chk-confirmed-1"}],
    })
    summary_conf = project_origin_candidate_review(
        enr_confirmed, meta=meta_confirmed, endpoint_value="cdn.example.test"
    )
    assert summary_conf is not None
    assert summary_conf["status"] == "confirmed"
    assert summary_conf["source_binding"] == "report_bound"
    assert summary_conf["authorization"] == "unverified"
    assert summary_conf["bound_reference_count"] == 1
    assert summary_conf["bound_check_ids"] == ["chk-confirmed-1"]

    enr_cand = _enrichment({
        "review_basis": "authorized",
        "references": [{"ordinal": 1, "provenance": "active_origin_check", "check_id": "chk-cand-2"}],
    })
    summary_cand = project_origin_candidate_review(
        enr_cand, meta=meta_confirmed, endpoint_value="cdn.example.test"
    )
    assert summary_cand is not None
    assert summary_cand["status"] == "candidate_matched"
    assert summary_cand["source_binding"] == "report_bound"
    assert summary_cand["authorization"] == "unverified"

    # Non-existent check_id stays unverified fail-closed.
    enr_unbound = _enrichment({
        "review_basis": "authorized",
        "references": [{"ordinal": 1, "provenance": "active_origin_check", "check_id": "chk-missing"}],
    })
    summary_unb = project_origin_candidate_review(
        enr_unbound, meta=meta_confirmed, endpoint_value="cdn.example.test"
    )
    assert summary_unb is not None
    assert summary_unb["status"] == "no_verifiable_source"
    assert summary_unb["source_binding"] == "unverified"
    assert summary_unb["authorization"] == "unverified"

    # Report-bound via active_observation sha256 also works (authorization stays unverified).
    enr_obs = _enrichment({
        "review_basis": "authorized",
        "references": [{"ordinal": 1, "provenance": "active_probe", "observation_sha256": "a" * 64}],
    })
    enr_obs["active_observation"] = [
        {"certificate_sha256": "a" * 64, "origin_status": "candidate_matched"}
    ]
    summary_obs = project_origin_candidate_review(enr_obs, endpoint_value="cdn.example.test")
    assert summary_obs is not None
    assert summary_obs["status"] == "candidate_matched"
    assert summary_obs["source_binding"] == "report_bound"
    assert summary_obs["authorization"] == "unverified"


def test_origin_candidate_review_blocks_cross_endpoint_check_id_hijack_and_self_declared_auth() -> None:
    meta = {
        "origin_checks": [
            {
                "check_id": "chk-host-a",
                "reference_host": "host-a.example.test",
                "target": "198.51.100.10",
                "origin_status": "confirmed",
            }
        ]
    }
    enr_host_b = _enrichment({
        "review_basis": "authorized",
        "references": [{"ordinal": 1, "provenance": "active_origin_check", "check_id": "chk-host-a"}],
    })
    # Host B citing Host A's check_id MUST fail closed!
    hijack = project_origin_candidate_review(
        enr_host_b, meta=meta, endpoint_value="host-b.example.test"
    )
    assert hijack is not None
    assert hijack["status"] == "no_verifiable_source"
    assert hijack["source_binding"] == "unverified"
    assert hijack["authorization"] == "unverified"
    assert "bound_reference_count" not in hijack

    # Calling without endpoint scope also refuses unscoped meta origin_checks.
    unscoped = project_origin_candidate_review(enr_host_b, meta=meta)
    assert unscoped is not None
    assert unscoped["status"] == "no_verifiable_source"
    assert unscoped["source_binding"] == "unverified"
    assert unscoped["authorization"] == "unverified"

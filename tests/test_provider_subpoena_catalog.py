"""Offline provider evidence request directory tests.

Discipline under test: verified official references are offline bibliographic
records (publisher/title/review date, never embedded or reconstructed URLs);
unverified leads must never expose contacts, entities, or invented channels;
edge stays distinct from origin/operator; JA4 is a low-specificity shared
signal only. All fixtures use reserved example domains, no network.
"""

from __future__ import annotations

import pytest

from fxapk.core.provider_review import (
    catalog_providers,
    catalog_request_route,
    load_provider_subpoena_catalog,
    match_catalog_providers,
)
from fxapk.report.letters import build_letters, catalog_appendix_lines


def _entry(pid: str) -> dict:
    return next(e for e in catalog_providers() if e["provider_id"] == pid)


def _attr(**layers: dict) -> dict:
    return {"ips": [{"ip": "192.0.2.10", **layers}]}


# NOTE: original tests at lines 32-208 (catalog load/validation, matching
# boundary cases) were lost by an accidental overwrite and must be restored
# from VCS (head 2285b0b3).


def test_load_error_shape_returns_empty_entries() -> None:
    cat = load_provider_subpoena_catalog()
    assert cat.get("kind") == "provider_subpoena_catalog"
    entries = catalog_providers({"providers": "not-a-list"})
    assert entries == []


def test_cloudfront_domain_edge_without_ips_is_edge_observed() -> None:
    # CloudFront CNAME / offline tenant distribution label already projected at
    # domain level: no resolved IPs are needed for the edge-only template.
    attribution = {"ips": [], "domain_edge_provider": {"name": "Amazon CloudFront"}}
    route = catalog_request_route(_entry("aws"), attribution)
    assert route["route"] == "observed"
    assert route["templates"] == [("edge_provider", "cdn_edge")]


def test_cname_plus_asn_only_hosting_is_not_observed_hosting() -> None:
    # CNAME gives the edge layer; the hosting layer here is only the shared
    # origin-ASN network label restated — never observed hosting/origin.
    attribution = {
        "ips": [{
            "ip": "192.0.2.10",
            "edge_provider": {"name": "Amazon CloudFront"},
            "hosting_provider": {"name": "Amazon EC2",
                                 "matched_signals": ["origin_asn_category"]},
        }],
    }
    route = catalog_request_route(_entry("aws"), attribution)
    assert route["route"] == "observed"
    assert route["templates"] == [("edge_provider", "cdn_edge")], (
        "ASN-only shared network evidence must not render as observed hosting"
    )


def test_hosting_with_ptr_or_independent_signal_still_observed() -> None:
    attribution = _attr(hosting_provider={
        "name": "Amazon EC2", "matched_signals": ["origin_asn_category", "ptr"]})
    route = catalog_request_route(_entry("aws"), attribution)
    assert route["route"] == "observed"
    assert route["templates"] == [("hosting_provider", "cloud_tenant")]


def _letter_report(where: str, subject: str, category: str = "IP") -> dict:
    return {
        "meta": {},
        "endpoints": [],
        "leads": [{
            "category": category,
            "value": "192.0.2.10",
            "advice": "建议调证",
            "where_to_request": where,
            "subject": subject,
            "evidence_to_obtain": ["租户实名认证材料"],
            "source_refs": [{
                "source": "fixture",
                "location": "fixture_member",
                "evidence_id": "ev-fixture-0001",
                "scope": "case_evidence",
            }],
        }],
    }


@pytest.mark.parametrize("hint,expect_name", [
    ("腾讯云（待核）", "腾讯云"),
    ("Cloudflare", "Cloudflare"),
    # Display name passes through the existing safe Markdown escaping.
    ("Amazon AWS 托管段", "Amazon Web Services \\(AWS\\)"),
])
def test_letter_appends_catalog_appendix(hint: str, expect_name: str) -> None:
    letters = build_letters(_letter_report(hint, ""))
    assert len(letters) == 1
    body = letters[0]["body_md"]
    assert "厂商调证受理参考" in body
    assert expect_name in body


def test_letter_appendix_verified_reference_is_offline_bibliography() -> None:
    body = build_letters(_letter_report("Amazon AWS", ""))[0]["body_md"]
    assert "已核验官方受理参考" in body
    ref_lines = [ln for ln in body.splitlines() if "Amazon Law Enforcement Guidelines（" in ln]
    assert len(ref_lines) == 1
    assert "Amazon Web Services" in ref_lines[0], "publisher renders in the bibliographic line"
    assert "核验日期 2026-11-29）" in ref_lines[0]
    assert "https://" not in body.split("厂商调证受理参考", 1)[1], (
        "no URL embedded or reconstructed anywhere in the appendix"
    )


@pytest.mark.parametrize("hint", ["Cloudflare", "Microsoft Azure"])
def test_policy_only_references_labeled_policy_not_intake(hint: str) -> None:
    body = build_letters(_letter_report(hint, ""))[0]["body_md"]
    assert "官方政策参考" in body
    assert "不证明**已核验的服务受理渠道或法律授权" in body
    assert "已核验官方受理参考" not in body


def test_lead_subject_registrant_never_drives_infra_appendix() -> None:
    # Subject is the registrant/ICP entity — often a person or the parent brand.
    # It must never be keyword-matched into an infrastructure appendix.
    letters = build_letters(_letter_report("某注册商（example.invalid）", "腾讯控股有限公司"))
    assert len(letters) == 1
    assert "厂商调证受理参考" not in letters[0]["body_md"]


def test_contact_lead_never_gets_infra_appendix() -> None:
    # QQ/WeChat contact leads are not an infrastructure lane: even if the recipient
    # text mentions a cloud product brand, no cloud/CDN appendix may be expanded.
    letters = build_letters(_letter_report("腾讯云（待核）", "", category="CONTACT"))
    assert len(letters) == 1
    assert "厂商调证受理参考" not in letters[0]["body_md"]


@pytest.mark.parametrize("pid,edge_name", [
    ("aws", "Amazon CloudFront"),
    ("microsoft_azure", "Azure CDN"),
    ("tencent_cloud", "Tencent EdgeOne"),
])
def test_multi_role_edge_evidence_selects_cdn_edge_only(pid: str, edge_name: str) -> None:
    attribution = _attr(edge_provider={"name": edge_name},
                        hosting_provider={"name": "Example Hosting (example.net)"})
    route = catalog_request_route(_entry(pid), attribution)
    assert route["route"] == "observed"
    assert route["templates"] == [("edge_provider", "cdn_edge")]
    lines = "\n".join(catalog_appendix_lines(edge_name, attribution))
    assert "回源" in lines
    assert "资源实例" not in lines  # no hosting/origin request proposed from edge evidence
    assert "不推断源站/托管方，也不推断运营者" in lines


def test_multi_role_hosting_only_when_positively_observed() -> None:
    route = catalog_request_route(_entry("aws"), _attr(hosting_provider={"name": "Amazon EC2"}))
    assert route == {"route": "observed", "roles": ["hosting_provider"],
                     "templates": [("hosting_provider", "cloud_tenant")]}


def test_ambiguous_or_ja4_only_context_keeps_unknown_candidate_route() -> None:
    ja4_only = _attr(tls={"ja4": "t13d_shared_fixture"}, ja4="t13d_shared_fixture")
    for attribution in (None, ja4_only, _attr(edge_provider={"name": "Fastly"})):
        route = catalog_request_route(_entry("aws"), attribution)
        assert route["route"] == "unknown_candidate"
        assert [r for r, _ in route["templates"]] == ["edge_provider", "hosting_provider"]
    lines = "\n".join(catalog_appendix_lines("Amazon AWS", ja4_only))
    assert "角色**未确定**（候选路线）" in lines
    assert "t13d_shared_fixture" not in lines


def test_route_never_attributes_service_operator() -> None:
    attribution = _attr(edge_provider={"name": "Cloudflare"},
                        service_operator={"name": "Cloudflare"})
    for entry in catalog_providers():
        route = catalog_request_route(entry, attribution)
        assert "service_operator" not in route["roles"]
    lines = "\n".join(catalog_appendix_lines("Cloudflare", attribution))
    assert "运营者认定须另有第一方证据" in lines
    assert "实际受理渠道未知" in lines and "最小必要字段" in lines


def test_letter_appendix_unverified_provider_never_fabricates_channel() -> None:
    letters = build_letters(_letter_report("腾讯云（待核）", ""))
    body = letters[0]["body_md"]
    assert "受理渠道**未核实**" in body
    assert "通用取证清单" in body
    # No invented contact anywhere: no mailto/tel/QQ-style channel tokens.
    assert "@" not in body.split("厂商调证受理参考", 1)[1]
    assert "已核验官方受理参考" not in body.split("腾讯云", 1)[1].split("###", 1)[0]


def test_letter_appendix_marks_edge_not_operator() -> None:
    letters = build_letters(_letter_report("Cloudflare", ""))
    body = letters[0]["body_md"]
    assert "不等于** App 实际运营者" in body or "不等于**" in body
    assert "运营者认定须另有第一方证据" in body


def test_letter_appendix_ja4_low_specificity_disclaimer() -> None:
    letters = build_letters(_letter_report("阿里云", ""))
    body = letters[0]["body_md"]
    assert "低区分度共享信号" in body


def test_letter_without_catalog_match_has_no_appendix() -> None:
    letters = build_letters(_letter_report("某不知名 IDC（example.invalid）", "未知主体"))
    assert len(letters) == 1
    assert "厂商调证受理参考" not in letters[0]["body_md"]


def _domain_report(where: str, attribution: dict | None = None,
                   category: str = "DOMAIN", value: str = "app.example.test") -> dict:
    report = _letter_report(where, "", category=category)
    report["leads"][0]["value"] = value
    if attribution is not None:
        report["endpoints"] = [{"kind": "domain", "value": value,
                                "enrichment": {"attribution": attribution}}]
    return report


@pytest.mark.parametrize("where", ["域名注册商：Cloudflare, Inc.", "域名注册商：Amazon Registrar"])
def test_registrar_only_domain_gets_no_infra_appendix(where: str) -> None:
    letters = build_letters(_domain_report(where))
    assert len(letters) == 1
    assert "厂商调证受理参考" not in letters[0]["body_md"]


def test_registrar_with_other_provider_edge_still_no_appendix() -> None:
    att = {"ips": [], "domain_edge_provider": {"name": "Amazon CloudFront"}}
    body = build_letters(_domain_report("域名注册商：Cloudflare, Inc.", att))[0]["body_md"]
    assert "厂商调证受理参考" not in body


def test_registrar_with_same_domain_ipless_edge_is_joined_edge_only() -> None:
    att = {"ips": [], "domain_edge_provider": {"name": "Cloudflare"}}
    letter = build_letters(_domain_report("域名注册商：Cloudflare, Inc.", att))[0]
    assert letter["attribution"] == att, "IP-less domain attribution must not be dropped"
    body = letter["body_md"]
    assert "归属链已观测角色" in body and "回源" in body
    assert "资源实例" not in body, "no speculative origin/host request"


@pytest.mark.parametrize("value,where", [
    ("腾讯云短信 (Tencent Cloud SMS)", "腾讯云计算（北京）有限责任公司"),
    ("阿里云短信 (Aliyun SMS / Dypns)", "阿里云计算有限公司"),
])
def test_sms_sdk_lead_maps_to_sms_checklist_only(value: str, where: str) -> None:
    letters = build_letters(_domain_report(where, category="SDK_SERVICE", value=value))
    assert len(letters) == 1
    appendix = letters[0]["body_md"].split("厂商调证受理参考", 1)[1]
    assert "短信签名/模板所属账号" in appendix
    for infra_text in ("资源实例", "回源", "基础设施角色", "解析记录"):
        assert infra_text not in appendix


def test_non_sms_sdk_lead_keeps_no_infra_appendix() -> None:
    letters = build_letters(_domain_report("腾讯云计算（北京）有限责任公司",
                                           category="SDK_SERVICE", value="腾讯 Bugly"))
    assert "厂商调证受理参考" not in letters[0]["body_md"]


def test_tencent_tcdn_alias_is_edge_only() -> None:
    hits = match_catalog_providers("Tencent TCDN")
    assert [(h["provider_id"], h["roles"]) for h in hits] == [("tencent_cloud", ["edge_provider"])]
    route = catalog_request_route(hits[0], None)
    assert route["templates"] == [("edge_provider", "cdn_edge")]
    assert match_catalog_providers("tcdn node") == []
    entry = _entry("tencent_cloud")
    assert catalog_request_route(entry, _attr(edge_provider={"name": "Tencent TCDN"}))[
        "templates"] == [("edge_provider", "cdn_edge")]
    hosting_only = catalog_request_route(entry, _attr(hosting_provider={"name": "Tencent TCDN"}))
    assert hosting_only["route"] == "unknown_candidate"


def test_overlong_recipient_is_not_interpreted() -> None:
    assert match_catalog_providers("Cloudflare " + "x" * 600) == []
    assert [h["provider_id"] for h in match_catalog_providers("腾讯云通信")] == ["tencent_im"]
    assert [h["provider_id"] for h in match_catalog_providers("Cloudflare")] == ["cloudflare"]

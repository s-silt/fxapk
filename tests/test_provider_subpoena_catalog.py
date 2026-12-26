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
    generic_evidence_template,
    load_provider_subpoena_catalog,
    match_catalog_providers,
)
from fxapk.report.letters import build_letters, catalog_appendix_lines


def _entry(pid: str) -> dict:
    return next(e for e in catalog_providers() if e["provider_id"] == pid)


def _attr(**layers: dict) -> dict:
    return {"ips": [{"ip": "192.0.2.10", **layers}]}


def test_catalog_loads_and_entries_are_valid() -> None:
    entries = catalog_providers()
    assert len(entries) >= 15, "catalog must cover the high-frequency provider set"
    categories = set()
    for entry in entries:
        assert entry["provider_id"]
        assert entry["categories"], entry["provider_id"]
        categories.update(entry["categories"])
        for role in entry["roles"]:
            assert role in {"hosting_provider", "edge_provider"}
    for required in {"cloud", "cdn", "dns", "object_storage", "im", "sms", "payment"}:
        assert required in categories, f"missing category coverage: {required}"


def test_verified_entries_carry_review_dates_and_offline_bibliography() -> None:
    verified = [e for e in catalog_providers() if e["intake_status"] == "verified_official"]
    assert len(verified) >= 3, "AWS/Cloudflare/Microsoft verified references expected"
    for entry in verified:
        assert entry["references"], entry["provider_id"]
        for ref in entry["references"]:
            assert ref["publisher"].strip(), "bibliographic reference must name its publisher"
            assert ref["title"].strip()
            assert ref["reviewed_on"], "verified reference must carry its review date"
            assert "url" not in ref, "offline bibliography never embeds or reconstructs URLs"


def test_unverified_leads_expose_no_contact_or_reference() -> None:
    unverified = [e for e in catalog_providers() if e["intake_status"] == "unverified_lead"]
    assert unverified, "domestic providers must be present as unverified leads"
    for entry in unverified:
        assert entry["references"] == [], (
            f"{entry['provider_id']}: unverified lead must not expose references"
        )


def test_tencent_and_huawei_policy_context_is_not_verified_intake() -> None:
    for pid in ("tencent_cloud", "huawei_cloud"):
        entry = next(e for e in catalog_providers() if e["provider_id"] == pid)
        assert entry["intake_status"] == "unverified_lead"
        assert entry["references"] == []


def test_verified_reference_without_review_date_is_demoted() -> None:
    fake_catalog = {
        "kind": "provider_subpoena_catalog",
        "providers": [{
            "provider_id": "example_cloud",
            "name": "Example Cloud",
            "categories": ["cloud"],
            "roles": ["hosting_provider"],
            "intake": {"status": "verified_official", "references": [
                {"title": "No date policy page", "publisher": "Example Publisher"},
            ]},
        }],
    }
    entries = catalog_providers(fake_catalog)
    assert len(entries) == 1
    assert entries[0]["intake_status"] == "unverified_lead"
    assert entries[0]["references"] == []


def test_verified_reference_carrying_url_is_rejected() -> None:
    # URLs are never accepted into the offline bibliography: a reference that
    # still carries one is demoted wholesale rather than partially kept.
    fake_catalog = {
        "kind": "provider_subpoena_catalog",
        "providers": [{
            "provider_id": "example_cloud",
            "categories": ["cloud"],
            "roles": ["hosting_provider"],
            "intake": {"status": "verified_official", "references": [
                {"title": "Policy page", "publisher": "Example Publisher",
                 "url": "https://example.com/policy", "reviewed_on": "2026-11-29"},
            ]},
        }],
    }
    entries = catalog_providers(fake_catalog)
    assert entries[0]["intake_status"] == "unverified_lead"
    assert entries[0]["references"] == []


def test_non_infrastructure_roles_are_dropped() -> None:
    fake_catalog = {
        "kind": "provider_subpoena_catalog",
        "providers": [{
            "provider_id": "example_im",
            "categories": ["im"],
            "roles": ["service_operator", "edge_provider"],
        }],
    }
    entries = catalog_providers(fake_catalog)
    assert entries[0]["roles"] == ["edge_provider"], (
        "service_operator must never survive validation"
    )


def test_generic_templates_exist_for_every_category_lane() -> None:
    for key in ("cloud_tenant", "cdn_edge", "dns_operator", "im_saas",
                "sms_channel", "payment_channel"):
        items = generic_evidence_template(key)
        assert len(items) >= 3, key
    assert generic_evidence_template("nonexistent_template") == []


def test_match_catalog_providers_is_offline_keyword_hint() -> None:
    hits = match_catalog_providers("Shodan org: Tencent cloud computing (Beijing)")
    assert any(h["provider_id"] == "tencent_cloud" for h in hits)
    assert all("service_operator" not in h["roles"] for h in hits)
    assert match_catalog_providers("") == []
    assert match_catalog_providers("example.invalid unrelated text") == []


def test_bare_parent_brand_does_not_match_tencent_cloud_or_im() -> None:
    # Registrant / company parent brand strings are not infrastructure evidence:
    # bare "Tencent" (without the cloud product token) must not select Tencent Cloud,
    # and must never collide into Tencent IM either. Ambiguous leads stay unexpanded.
    for text in ("Tencent Holdings Ltd", "腾讯控股有限公司", "tencent", "腾讯"):
        hits = match_catalog_providers(text)
        assert not any(h["provider_id"] == "tencent_cloud" for h in hits), text
        assert not any(h["provider_id"] == "tencent_im" for h in hits), text


def test_dnspod_matches_only_dnspod_entry_not_tencent_cloud() -> None:
    hits = match_catalog_providers("权威解析 DNSPod 侧（待核）")
    pids = {h["provider_id"] for h in hits}
    assert "dnspod" in pids
    assert "tencent_cloud" not in pids, "pure DNS lane must not expand into unrelated cloud/CDN"


def test_tencent_im_alias_does_not_expand_tencent_cloud() -> None:
    pids = {h["provider_id"] for h in match_catalog_providers("腾讯云通信（待核）")}
    assert pids == {"tencent_im"}


@pytest.mark.parametrize("text", [
    "subject to laws of general applicability",
    "laws.example.test",
    "aws.example.test",
    "host-aws-01.example.test",
    "drawstring amazonian microsoftware",
])
def test_match_catalog_providers_rejects_embedded_alias(text: str) -> None:
    assert not any(h["provider_id"] == "aws" for h in match_catalog_providers(text))
    assert not any(h["provider_id"] == "microsoft_azure" for h in match_catalog_providers(text))


@pytest.mark.parametrize("text,pid", [
    ("Amazon EC2", "aws"),
    ("AWS 托管段", "aws"),
    ("Microsoft   Azure", "microsoft_azure"),
    ("Cloudflare, Inc.", "cloudflare"),
    ("腾讯云（待核）", "tencent_cloud"),
])
def test_match_catalog_providers_token_positives(text: str, pid: str) -> None:
    assert any(h["provider_id"] == pid for h in match_catalog_providers(text))


def _label_catalog(alias: str) -> dict:
    return {"providers": [{"provider_id": "synthetic_cloud", "categories": ["cloud"],
                           "match_keywords": [alias]}]}


@pytest.mark.parametrize("text,alias,hit", [
    ("ec2-192-0-2-10.compute-1.example.com", "example", True),
    ("host.example.com", "ample", False),
    ("host.example.com.test", "example", False),
])
def test_match_catalog_providers_domain_label_boundary(text: str, alias: str, hit: bool) -> None:
    assert bool(match_catalog_providers(text, _label_catalog(alias))) is hit


def test_role_markers_ignore_embedded_letters() -> None:
    attribution = _attr(edge_provider={"name": "Flaws CDN (laws.example.test)"},
                        hosting_provider={"name": "Example Hosting (aws.example.test)"})
    assert catalog_request_route(_entry("aws"), attribution)["route"] == "unknown_candidate"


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
        "name": "Amazon EC2", "role": "cloud_host", "category": "cloud",
        "matched_signals": ["origin_asn_category", "ptr"]})
    route = catalog_request_route(_entry("aws"), attribution)
    assert route["route"] == "observed"
    assert route["templates"] == [("hosting_provider", "cloud_tenant")]


@pytest.mark.parametrize("role,category", [("idc_host", "idc"),
                                           ("hosting_reseller", "hosting_reseller")])
def test_other_recognised_host_pairs_observed(role: str, category: str) -> None:
    attribution = _attr(hosting_provider={
        "name": "Amazon EC2", "role": role, "category": category,
        "matched_signals": ["origin_asn_category", "ptr"]})
    assert catalog_request_route(_entry("aws"), attribution)["templates"] == [
        ("hosting_provider", "cloud_tenant")]


@pytest.mark.parametrize("extra", [
    # Production-shaped _hosting_provider output for a security-proxy origin ASN.
    {"role": "security_proxy", "category": "security_proxy"},
    {"role": "cdn", "category": "cdn"},
    {},  # no explicit role/category
    {"role": "cloud_host"},  # category missing
    {"category": "cloud"},  # role missing
    {"role": "host", "category": "unknown"},
    {"role": "cloud_host", "category": "security_proxy"},  # conflicting
    {"role": "idc_host", "category": "cloud"},  # conflicting
    {"role": ["cloud_host"], "category": "cloud"},  # malformed
    {"role": "cloud_host", "category": "cloud", "roles": ["cloud_host", "reverse_proxy"]},
    {"role": "cloud_host", "category": "cloud", "categories": "cloud"},
])
def test_hosting_without_explicit_qualifying_role_is_not_observed(extra: dict) -> None:
    attribution = _attr(edge_provider={"name": "Amazon CloudFront"}, hosting_provider={
        "name": "Amazon EC2", "matched_signals": ["origin_asn_category", "ptr"], **extra})
    route = catalog_request_route(_entry("aws"), attribution)
    assert route == {"route": "observed", "roles": ["edge_provider"],
                     "templates": [("edge_provider", "cdn_edge")]}


@pytest.mark.parametrize("signals", [None, "ptr", [], [None], [""], ["origin_asn_category"]])
def test_cloudfront_edge_with_legacy_or_malformed_hosting_is_edge_only(signals) -> None:
    hosting = {"name": "Amazon EC2"}
    if signals is not None:
        hosting["matched_signals"] = signals
    attribution = _attr(edge_provider={"name": "Amazon CloudFront"}, hosting_provider=hosting)
    route = catalog_request_route(_entry("aws"), attribution)
    assert route == {"route": "observed", "roles": ["edge_provider"],
                     "templates": [("edge_provider", "cdn_edge")]}


@pytest.mark.parametrize("field,value", [("category", "CDN"), ("role", "cdn"),
                                         ("category", "proxy"), ("roles", ["edge_provider"]),
                                         ("role", "security_proxy"),
                                         ("category", "security_proxy")])
def test_cloudfront_edge_with_cdn_role_hosting_row_is_edge_only(field: str, value) -> None:
    hosting = {"name": "Amazon EC2", "role": "cloud_host", "category": "cloud",
               "matched_signals": ["origin_asn_category", "ptr"]}
    hosting[field] = value
    attribution = _attr(edge_provider={"name": "Amazon CloudFront"}, hosting_provider=hosting)
    route = catalog_request_route(_entry("aws"), attribution)
    assert route == {"route": "observed", "roles": ["edge_provider"],
                     "templates": [("edge_provider", "cdn_edge")]}


def test_cloudfront_edge_with_corroborated_separate_hosting_keeps_both() -> None:
    attribution = _attr(edge_provider={"name": "Amazon CloudFront"}, hosting_provider={
        "name": "Amazon EC2", "role": "cloud_host", "category": "cloud",
        "matched_signals": ["origin_asn_category", "ptr"]})
    route = catalog_request_route(_entry("aws"), attribution)
    assert route["roles"] == ["edge_provider", "hosting_provider"]
    assert route["templates"] == [("edge_provider", "cdn_edge"),
                                  ("hosting_provider", "cloud_tenant")]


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
    route = catalog_request_route(_entry("aws"), _attr(hosting_provider={
        "name": "Amazon EC2", "role": "cloud_host", "category": "cloud",
        "matched_signals": ["origin_asn_category", "ptr"]}))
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


def test_mixed_registrar_and_cdn_recipient_keeps_cdn_only() -> None:
    where = "域名注册商：Cloudflare, Inc.；CDN 服务商：Fastly"
    for att in (None, {"ips": [], "domain_edge_provider": {"name": "Fastly"}}):
        body = build_letters(_domain_report(where, att))[0]["body_md"]
        appendix = body.split("厂商调证受理参考", 1)[1]
        assert "### Fastly" in appendix
        assert "Cloudflare" not in appendix, "registrar-only brand must not become CDN candidate"


def test_mixed_recipient_registrar_brand_kept_when_same_domain_observed() -> None:
    att = {"ips": [], "domain_edge_provider": {"name": "Cloudflare"}}
    where = "域名注册商：Cloudflare, Inc.；CDN 服务商：Fastly"
    appendix = build_letters(_domain_report(where, att))[0]["body_md"].split("厂商调证受理参考", 1)[1]
    assert "### Fastly" in appendix and "### Cloudflare" in appendix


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


def test_push_and_rtc_saas_templates_and_entries() -> None:
    for key in ("push_saas", "rtc_saas"):
        assert len(generic_evidence_template(key)) >= 3, key
    by_id = {e["provider_id"]: e for e in catalog_providers()}
    assert by_id["agora"]["evidence_template"] == "rtc_saas"
    for provider_id in ("jpush", "getui", "umeng_push"):
        entry = by_id[provider_id]
        assert entry["evidence_template"] == "push_saas" and entry["roles"] == []
        assert entry["intake_status"] == "unverified_lead" and entry["references"] == []
    assert [h["provider_id"] for h in match_catalog_providers("极光推送 JPush 服务")] == ["jpush"]
    assert [h["provider_id"] for h in match_catalog_providers("个推（getui）")] == ["getui"]
    assert [h["provider_id"] for h in match_catalog_providers("声网 Agora")] == ["agora"]


@pytest.mark.parametrize(("hint", "template_line"), [
    ("极光推送", "推送下发记录"),
    ("声网 Agora", "频道/房间创建与加入记录"),
])
def test_push_rtc_letter_appendix_uses_service_template(hint: str, template_line: str) -> None:
    body = build_letters(_letter_report(hint, "", category="SDK_SERVICE"))[0]["body_md"]
    assert "厂商调证受理参考" in body and template_line in body
    assert "基础设施角色" not in body



def _sdk_rule_lead(name: str) -> dict:
    from fxapk.core.registry import load_rules

    rules = load_rules("sdks")
    assert isinstance(rules, dict)
    rule = next(r for r in rules["sdks"] if r["name"] == name)
    lead = _letter_report(rule.get("where_to_request") or rule["vendor"], rule["vendor"], category="SDK_SERVICE")
    lead["leads"][0]["value"] = rule["name"]
    return lead


@pytest.mark.parametrize(("sdk_name", "expect"), [
    ("极光推送 (JPush / JIGUANG)", "极光推送 JPush"),
    ("个推 (GeTui / Getui)", "个推 Getui"),
    ("友盟推送 (UMeng Push)", "友盟推送"),
])
def test_real_push_sdk_rules_reach_push_template(sdk_name: str, expect: str) -> None:
    body = build_letters(_sdk_rule_lead(sdk_name))[0]["body_md"]
    assert f"### {expect}" in body and "推送下发记录" in body


def test_umeng_analytics_does_not_get_push_template() -> None:
    body = build_letters(_sdk_rule_lead("友盟统计 (UMeng Analytics)"))[0]["body_md"]
    assert "### 友盟推送" not in body and "推送下发记录" not in body



def test_sdk_target_matching_only_adds_push_and_rtc_entries() -> None:
    assert match_catalog_providers("U-Push") == []
    report = _sdk_rule_lead("网易云信 (NetEase IM / NIM)")
    lead = report["leads"][0]
    recipient_only = catalog_appendix_lines(lead["where_to_request"], None, allow_infra=False)
    body = build_letters(report)[0]["body_md"]
    # IM 路由仍只按受文机关匹配：标的名里的「网易云信」不得新增附录。
    assert ("### 网易云信" in body) is any("### 网易云信" in line for line in recipient_only)

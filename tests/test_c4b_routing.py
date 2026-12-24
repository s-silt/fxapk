"""C4b：Serverless/边缘租户默认域、对象存储补齐与路径式、商户号真值、分层核查路由与 Top-N 排序。"""

from __future__ import annotations

import pytest

from fxapk.analyzers.payment import PaymentAnalyzer
from fxapk.config.discover import classify_dead_drop_url
from fxapk.core import infra
from fxapk.core.attribution import is_edge_layer, tenant_distribution_edge
from fxapk.core.closure.routing import build_provider_routing, report_level_routes
from fxapk.core.closure.targets import _target_rank
from fxapk.core.models import Endpoint, Evidence, Lead, LeadCategory
from tests.conftest import FakeContext


@pytest.mark.parametrize(("host", "provider", "product", "role"), [
    ("service-ab12cd-1250000000.gz.apigw.tencentcs.com", "腾讯云计算（北京）有限责任公司", "腾讯云 API 网关", "cdn"),  # leak-scan: allow 腾讯云 API 网关默认域形态夹具，非案件 IOC
    ("pay-api-svc-ab12cd.cn-hangzhou.fcapp.run", "阿里云计算有限公司", "阿里云函数计算 FC", "serverless_function"),
    ("relay.acct-sub.workers.dev", "Cloudflare, Inc.", "Cloudflare Workers", "cdn"),
    ("landing-page.pages.dev", "Cloudflare, Inc.", "Cloudflare Pages", "cdn"),
    ("pay-front.vercel.app", "Vercel Inc.", "Vercel", "cdn"),
])
def test_tenant_default_domains_are_lookup_keys_not_operators(host, provider, product, role) -> None:
    assert infra.tenant_distribution(host) == (provider, host)
    advice, reason = infra.classify_domain(host)
    assert advice == infra.ADVICE_INVESTIGATE and host in reason and product in reason
    edge = tenant_distribution_edge(host)
    assert edge is not None and is_edge_layer(edge)
    assert (edge["product"], edge["role"], edge["request_target"]) == (product, role, provider)
    assert f"检索键（完整默认域名）：{host}" in edge["request_evidence_fields"]


@pytest.mark.parametrize("host", [
    "workers.dev", "pages.dev", "vercel.app", "cn-hangzhou.fcapp.run", "gz.apigw.tencentcs.com",  # leak-scan: allow 腾讯云 API 网关默认域形态夹具，非案件 IOC
    "service-ab12cd.gz.apigw.tencentcs.com",  # 缺 APPID 段  # leak-scan: allow 腾讯云 API 网关默认域形态夹具，非案件 IOC
])
def test_bare_platform_domains_are_not_tenant_keys(host) -> None:
    assert infra.tenant_distribution(host) is None


def test_cloudfront_distribution_text_is_unchanged() -> None:
    edge = tenant_distribution_edge("d1234567890abc.cloudfront.net")  # leak-scan: allow CloudFront 默认分发域形态夹具，非案件 IOC
    assert edge is not None and edge["product"] == "Amazon CloudFront" and edge["role"] == "cdn"
    assert any("CloudFront Distribution lookup key" in f for f in edge["request_evidence_fields"])


def test_tos_host_style_bucket() -> None:
    assert infra.tenant_bucket("evil-cfg.tos-cn-beijing.volces.com") == ("火山引擎 TOS", "evil-cfg")  # leak-scan: allow 火山 TOS 端点形态夹具，非案件 IOC
    assert infra.tenant_bucket("tos-cn-beijing.volces.com") is None  # leak-scan: allow 火山 TOS 端点形态夹具，非案件 IOC


@pytest.mark.parametrize(("url", "expected"), [
    ("https://bj.bcebos.com/evil-cfg/a.json", ("百度智能云 BOS", "evil-cfg", "bj.bcebos.com")),  # leak-scan: allow 百度 BOS 端点形态夹具，非案件 IOC
    ("https://gz.zos.ctyun.cn/evil-cfg/a.json", ("天翼云 ZOS", "evil-cfg", "gz.zos.ctyun.cn")),  # leak-scan: allow 天翼云 ZOS 端点形态夹具，非案件 IOC
    ("https://tos-cn-beijing.volces.com/evil-cfg/a.json", ("火山引擎 TOS", "evil-cfg", "tos-cn-beijing.volces.com")),  # leak-scan: allow 火山 TOS 端点形态夹具，非案件 IOC
    ("https://ks3-cn-beijing.ksyuncs.com/evil-cfg/a.json", ("金山云 KS3", "evil-cfg", "ks3-cn-beijing.ksyuncs.com")),  # leak-scan: allow 金山 KS3 端点形态夹具，非案件 IOC
    ("https://oss-cn-hangzhou.aliyuncs.com/evil-cfg/a.json", ("阿里云 OSS", "evil-cfg", "oss-cn-hangzhou.aliyuncs.com")),  # leak-scan: allow 阿里云 OSS 端点形态夹具，非案件 IOC
    ("https://evil-cfg.bj.bcebos.com/a.json", None),          # 虚拟主机式不是路径式  # leak-scan: allow 百度 BOS 端点形态夹具，非案件 IOC
    ("https://oss-cn-hangzhou-internal.aliyuncs.com/evil-cfg/a.json", None),  # leak-scan: allow 阿里云 OSS 端点形态夹具，非案件 IOC
    ("https://bj.bcebos.com/", None),  # leak-scan: allow 百度 BOS 端点形态夹具，非案件 IOC
    ("https://bj.bcebos.com/x/a.json", None),                 # 桶名不合法（过短）  # leak-scan: allow 百度 BOS 端点形态夹具，非案件 IOC
    ("ftp://bj.bcebos.com/evil-cfg/a.json", None),  # leak-scan: allow 百度 BOS 端点形态夹具，非案件 IOC
    ("https://s3.ap-east-1.amazonaws.com/evil.cfg.bucket/a.json", ("AWS S3", "evil.cfg.bucket", "s3.ap-east-1.amazonaws.com")),  # leak-scan: allow AWS S3 端点形态夹具，非案件 IOC
    ("https://obs.cn-north-4.myhuaweicloud.com/evil.cfg/a.json", ("华为云 OBS", "evil.cfg", "obs.cn-north-4.myhuaweicloud.com")),  # leak-scan: allow 华为云 OBS 端点形态夹具，非案件 IOC
    ("https://oss-cn-hangzhou.aliyuncs.com/evil.cfg/a.json", None),   # OSS 桶名不允许含点  # leak-scan: allow 阿里云 OSS 端点形态夹具，非案件 IOC
    ("https://bj.bcebos.com/Evil-Cfg/a.json", None),                   # 大写不是合法桶名，不改写成小写  # leak-scan: allow 百度 BOS 端点形态夹具，非案件 IOC
])
def test_path_style_bucket(url, expected) -> None:
    assert infra.path_style_bucket(url) == expected


@pytest.mark.parametrize(("url", "kind"), [
    ("https://bj.bcebos.com/evil-cfg/conf.dat", "baidu-bos"),  # leak-scan: allow 百度 BOS 端点形态夹具，非案件 IOC
    ("https://evil-cfg.bj.bcebos.com/conf.dat", "baidu-bos"),  # leak-scan: allow 百度 BOS 端点形态夹具，非案件 IOC
    ("https://gz.zos.ctyun.cn/evil-cfg/conf.dat", "ctyun-zos"),  # leak-scan: allow 天翼云 ZOS 端点形态夹具，非案件 IOC
    ("https://tos-cn-beijing.volces.com/evil-cfg/conf.dat", "volcengine-tos"),  # leak-scan: allow 火山 TOS 端点形态夹具，非案件 IOC
    ("https://evil-cfg.tos-cn-beijing.volces.com/conf.dat", "volcengine-tos"),  # leak-scan: allow 火山 TOS 端点形态夹具，非案件 IOC
    ("https://ks3-cn-beijing.ksyuncs.com/evil-cfg/conf.dat", "kingsoft-ks3"),  # leak-scan: allow 金山 KS3 端点形态夹具，非案件 IOC
])
def test_dead_drop_discovery_covers_new_storage_families(url, kind) -> None:
    assert classify_dead_drop_url(url) == kind
    # 路径式只有桶、没有对象键：不是具体对象。
    if infra.path_style_bucket(url):
        assert classify_dead_drop_url(url.rsplit("/", 1)[0]) is None


def test_payment_merchant_ids_are_structured_values() -> None:
    ctx = FakeContext(dex_strings=[
        '{"mch_id":"1234567890","sub_mch_id": "1600000001"}',
        "商户号：1999999999",
        "partner_id=2088123412341234",
        "merchant_no=12345",            # 过短
        "mch_id=1234567890123",         # 13 位：超出商户号长度
        "partner_id=1234567890",        # 不是 2088 开头的 PID
        "order_id=1234567890",          # 不是商户号键
        "not_mch_id=1234567891",        # 键名前接字母/下划线：不是完整键名
        "mch_id=1234567892abc",         # 数字值后接字母：值边界不成立
        "mch_id=1234567893.5",
        '"mch_id":"12345678941234567890"',   # 超长：不截取数字前缀
        "mch_id='1234567895\"",          # 引号不成对
        "mch_id=1234567896-01",
    ])
    values = {lead.value for lead in PaymentAnalyzer().analyze(ctx).leads if lead.category == LeadCategory.PAYMENT}
    assert {"mch_id=1234567890", "sub_mch_id=1600000001", "mch_id=1999999999",
            "alipay_pid=2088123412341234"} <= values
    assert not any(v.endswith("=12345") or v.endswith("=1234567890123") for v in values)
    assert "alipay_pid=1234567890" not in values and "mch_id=2088123412341234" not in values
    assert not {"mch_id=1234567891", "mch_id=1234567892", "mch_id=1234567893", "mch_id=1234567894",
                "mch_id=1234567895"} & values
    assert not any(v.startswith("alipay_pid=") and v != "alipay_pid=2088123412341234" for v in values)


def _lead(category: LeadCategory, value: str, where: str = "") -> Lead:
    return Lead(category=category, value=value, where_to_request=where)


def test_report_level_routes_collect_storage_payment_and_team_id() -> None:
    routes = report_level_routes(
        {"ios_bundle": {"team_id": "ABCDE12345", "profile_team_id": "ABCDE12345"}},
        [
            _lead(LeadCategory.REMOTE_CONFIG, "https://tos-cn-beijing.volces.com/evil-cfg/conf.dat"),  # leak-scan: allow 火山 TOS 端点形态夹具，非案件 IOC
            _lead(LeadCategory.REMOTE_CONFIG, "https://evil-cfg.bj.bcebos.com/conf.dat"),  # leak-scan: allow 百度 BOS 端点形态夹具，非案件 IOC
            _lead(LeadCategory.REMOTE_CONFIG, "https://evil-cfg.bj.bcebos.com/conf2.dat"),  # leak-scan: allow 百度 BOS 端点形态夹具，非案件 IOC
            _lead(LeadCategory.PAYMENT, "mch_id=1234567890", "财付通"),
            _lead(LeadCategory.PAYMENT, "支付宝 (Alipay SDK)"),
        ],
    )
    by_layer = {(r["layer"], r["basis"]): r for r in routes}
    assert by_layer[("object_storage", "path_style_bucket")]["lookup_keys"] == ["evil-cfg", "tos-cn-beijing.volces.com"]  # leak-scan: allow 火山 TOS 端点形态夹具，非案件 IOC
    assert by_layer[("object_storage", "tenant_bucket_host")]["lookup_keys"] == ["evil-cfg", "evil-cfg.bj.bcebos.com"]  # leak-scan: allow 百度 BOS 端点形态夹具，非案件 IOC
    assert by_layer[("payment_merchant", "payment_merchant_assignment")]["lookup_keys"] == ["mch_id=1234567890"]
    assert by_layer[("apple_team_id", "ios_bundle_team_identifier")]["lookup_keys"] == ["ABCDE12345"]
    assert len(routes) == 4  # 同桶两条对象只出一条；SDK 名称不是检索键


def test_upstream_tier_never_uses_edge_ips() -> None:
    domain = Endpoint(kind="domain", value="pay.evil-synthetic.test", enrichment={
        "rdap": {"registrar": "Example Registrar", "nameservers": ["ns1.dns-example.test"]},
        "resolved_ip_enrichment": {
            "8.8.8.8": {"attribution": {"ips": [{"edge_provider": {"name": "Cloudflare", "tier": "confirmed"}}]}},
            "8.8.4.4": {},
        },
    })

    def child(ip: str, provider: str) -> dict:
        return {"value": ip, "layers": {"request_target": {"evidence": {"provider": provider}}}}

    target = {"value": domain.value, "resolved_ip_targets": [child("8.8.8.8", "Cloudflare"), child("8.8.4.4", "Example IDC")]}
    (row,) = build_provider_routing([domain], [target], {}, [])["targets"]
    tiers = {t["tier"]: t for t in row["tiers"]}
    assert tiers[1]["provider"] == "Example Registrar" and tiers[1]["lookup_keys"] == ["pay.evil-synthetic.test"]
    assert tiers[2]["lookup_keys"] == ["ns1.dns-example.test", "pay.evil-synthetic.test"]
    assert tiers[3]["status"] == "unknown"
    upstream = [(t["provider"], t["lookup_keys"]) for t in row["tiers"] if t["tier"] == 5]
    assert upstream == [("Example IDC", ["8.8.4.4"])]


def test_code_consumer_bound_targets_rank_before_dead_literals() -> None:
    ev = Evidence(source="dex", location="Lcom/example/Api;")
    bound = Endpoint(kind="domain", value="b.evil-synthetic.test", evidences=[ev], enrichment={
        "config_consumer_bindings": [{"candidates": [{"status": "consumer_candidate"}]}]})
    unbound = Endpoint(kind="domain", value="a.evil-synthetic.test", evidences=[ev], enrichment={
        "config_consumer_bindings": [{"candidates": []}]})
    assert _target_rank(bound, 2) < _target_rank(unbound, 0)



def test_serverless_function_needs_no_origin_and_parent_edge_ips_stay_out_of_upstream() -> None:
    from fxapk.core.closure.layers import _origin_status

    fc = "pay-api-svc-ab12cd.cn-hangzhou.fcapp.run"  # leak-scan: allow 阿里云函数计算默认域形态夹具，非案件 IOC
    edge = tenant_distribution_edge(fc)
    assert _origin_status({"attribution": {"edge_provider": edge}})["required"] is False
    cf = tenant_distribution_edge("d1234567890abc.cloudfront.net")  # leak-scan: allow CloudFront 默认分发域形态夹具，非案件 IOC
    assert _origin_status({"attribution": {"edge_provider": cf}})["required"] is True

    domain = Endpoint(kind="domain", value="pay.evil-synthetic.test", enrichment={
        "attribution": {"ips": [{"ip": "8.8.8.8", "edge_provider": {"inherited_from_domain": True, "name": "X"}}]},
        "resolved_ip_enrichment": {"8.8.8.8": {}},
    })
    target = {"value": domain.value, "resolved_ip_targets": [
        {"value": "8.8.8.8", "layers": {"request_target": {"evidence": {"provider": "Amazon"}}}}]}
    tiers = {t["tier"]: t for t in build_provider_routing([domain], [target], {}, [])["targets"][0]["tiers"]}
    assert tiers[5]["status"] == "unknown" and tiers[5]["lookup_keys"] == []


def test_ov_ev_tier_routes_to_issuing_ca_and_saas_keys_are_routed() -> None:
    domain = Endpoint(kind="domain", value="pay.evil-synthetic.test", enrichment={
        "tls": {"certificate_issuer": {"organization": "Example CA Ltd"}, "certificate_sha256": "a" * 64}})
    target = {"value": domain.value, "actual_service_operator": {
        "status": "partial", "evidence": {"source": "tls_certificate_ov_ev", "name": "Evil Pay Ltd",
                                          "certificate_sha256": "a" * 64}}}
    tiers = build_provider_routing([domain], [target], {}, [])["targets"][0]["tiers"]
    (ca,) = [t for t in tiers if t["layer"] == "ov_ev_certificate_ca"]
    assert (ca["provider"], ca["lookup_keys"]) == ("Example CA Ltd", ["a" * 64])
    (saas,) = report_level_routes({}, [_lead(LeadCategory.CONFIG_KEY, "GETUI_APPID=abc123", "每日互动（个推）"),
                                      _lead(LeadCategory.CONFIG_KEY, "favicon_mmh3=13579", "待核")])
    assert (saas["layer"], saas["provider"], saas["lookup_keys"]) == ("saas_app_key", "每日互动（个推）", ["GETUI_APPID=abc123"])
    # 证书指纹对不上时不配签发方。
    domain.enrichment["tls"]["certificate_sha256"] = "b" * 64
    tiers = build_provider_routing([domain], [target], {}, [])["targets"][0]["tiers"]
    assert next(t for t in tiers if t["layer"] == "ov_ev_certificate_ca")["provider"] is None
    domain.enrichment["tls"]["certificate_sha256"] = "a" * 64
    tiers = build_provider_routing([domain], [target], {}, [])["targets"][0]["tiers"]
    assert next(t for t in tiers if t["layer"] == "ov_ev_certificate_ca")["provider"] == "Example CA Ltd"



def test_domain_level_and_per_ip_edges_route_to_tier_three_not_upstream() -> None:
    pages = "landing-page.pages.dev"  # leak-scan: allow Cloudflare Pages 默认域形态夹具，非案件 IOC
    domain = Endpoint(kind="domain", value=pages, enrichment={
        "attribution": {"domain_edge_provider": tenant_distribution_edge(pages), "ips": []},
        "resolved_ip_enrichment": {"8.8.8.8": {}},
    })
    target = {"value": pages, "resolved_ip_targets": [
        {"value": "8.8.8.8", "layers": {"request_target": {"evidence": {"provider": "Cloudflare"}}}}]}
    tiers = build_provider_routing([domain], [target], {}, [])["targets"][0]["tiers"]
    assert [t["provider"] for t in tiers if t["tier"] == 5] == [None]
    assert next(t for t in tiers if t["tier"] == 3)["provider"] == "Cloudflare, Inc."

    cname = Endpoint(kind="domain", value="cdn.evil-synthetic.test", enrichment={
        "attribution": {"ips": [{"ip": "1.1.1.1", "edge_provider": {"name": "Cloudflare", "tier": "confirmed"}}]}})
    tiers = build_provider_routing([cname], [{"value": cname.value}], {}, [])["targets"][0]["tiers"]
    tier3 = next(t for t in tiers if t["tier"] == 3)
    assert (tier3["provider"], tier3["lookup_keys"], tier3["basis"]) == ("Cloudflare", ["cdn.evil-synthetic.test"], "per_ip_edge_provider")


def test_upstream_keys_stay_grouped_by_provider() -> None:
    domain = Endpoint(kind="domain", value="pay.evil-synthetic.test", enrichment={
        "resolved_ip_enrichment": {"8.8.8.8": {}, "8.8.4.4": {}, "1.0.0.1": {}}})

    def child(ip: str, provider: str) -> dict:
        return {"value": ip, "layers": {"hosting_delivery": {"evidence": {"provider": provider}}}}

    target = {"value": domain.value, "resolved_ip_targets": [
        child("8.8.8.8", "Zeta IDC"), child("8.8.4.4", "Alpha Cloud"), child("1.0.0.1", "Zeta IDC")]}
    upstream = [t for t in build_provider_routing([domain], [target], {}, [])["targets"][0]["tiers"] if t["tier"] == 5]
    assert [(t["provider"], t["lookup_keys"]) for t in upstream] == [
        ("Alpha Cloud", ["8.8.4.4"]), ("Zeta IDC", ["1.0.0.1", "8.8.8.8"])]

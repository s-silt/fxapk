"""Tests for M3 L2 exclusive origin filtering and dual-plane sideload correlator."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest

from fxapk.core import tld_policy
from fxapk.core.sideload_correlator import (
    AttributionLevel,
    assess_sideload,
    verify_attribution_binding,
)
from fxapk.core.sideload_trust import (
    MODEL_SCOPE_POLICY,
    TRUSTED_BASELINE_SCHEMA,
    load_trusted_signer_baseline,
    seal_trusted_signer_baseline,
)
from tests.test_sideload_m1_trust_gate import (
    _build_unsigned_zip,
    _make_key_and_cert,
    _sign_zip_v2_v3,
)


@pytest.mark.parametrize(
    "host",
    [
        "tenant1.pages.dev",
        "worker1.acct.workers.dev",
        "pub-abcdef0123456789.r2.dev",
        "user1.github.io",
        "raw.githubusercontent.com",
        "demo.vercel.app",
        "demo.netlify.app",
        "d111111abcdef8.cloudfront.net",  # leak-scan: allow PSL private CDN suffix L2 exclusion fixture
        "bucket1.s3.ap-east-1.amazonaws.com",  # leak-scan: allow AWS S3 virtual-hosted bucket L2 exclusion fixture
        "s3.ap-east-1.amazonaws.com",  # leak-scan: allow AWS S3 regional endpoint L2 exclusion fixture
        "bucket1.oss-cn-hangzhou.aliyuncs.com",  # leak-scan: allow Aliyun OSS bucket L2 exclusion fixture
        "bucket1.cos.ap-guangzhou.myqcloud.com",  # leak-scan: allow Tencent COS bucket L2 exclusion fixture
        "bucket1.obs.cn-north-4.myhuaweicloud.com",  # leak-scan: allow Huawei OBS bucket L2 exclusion fixture
        "0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com",  # leak-scan: allow Cloudflare R2 endpoint L2 exclusion fixture
        "storage.googleapis.com",  # leak-scan: allow GCS shared endpoint L2 exclusion fixture
        "appassets.androidplatform.net",  # leak-scan: allow Android WebViewAssetLoader virtual origin L2 exclusion fixture
        "user.gitee.io",  # leak-scan: allow Gitee Pages multi-tenant L2 exclusion fixture
        "tos-cn-beijing-internal.volces.com",  # leak-scan: allow Volcengine internal storage L2 exclusion fixture
        "ks3-cn-beijing-internal.ksyuncs.com",  # leak-scan: allow Kingsoft internal storage L2 exclusion fixture
        "tenant.w.kunluncan.com",  # leak-scan: allow CDN provider CNAME suffix L2 exclusion fixture
        "tenant.cdn.dnsv1.com",  # leak-scan: allow Tencent CDN snapshot CNAME suffix L2 exclusion fixture
        "portal-alpha.test..",
        "localhost",
        "sub.localhost",
        "127.0.0.1",
        "192.0.2.10",
        "example.com",
        "dl.example.com",
        "bad.invalid",
        "co.uk",  # leak-scan: allow bare multi-label ICANN public suffix L2 rejection fixture
    ],
)
def test_l2_exclusive_origin_rejects_shared_storage_hosting_and_virtual_domains(host: str) -> None:
    assert tld_policy.exclusive_registrable_origin(host) is None


def test_l2_exclusive_origin_rejects_all_fetch_correlation_public_hosts() -> None:
    from fxapk.core import fetch_correlation

    for pub in sorted(fetch_correlation.PUBLIC):
        assert tld_policy.exclusive_registrable_origin(pub) is None
        assert tld_policy.exclusive_registrable_origin(f"sub.{pub}") is None


def test_l2_exclusive_origin_matches_private_custom_and_multi_label_icann_domains() -> None:
    assert tld_policy.exclusive_registrable_origin("dl.portal-alpha.test") == "portal-alpha.test"
    assert tld_policy.exclusive_registrable_origin("api.portal-alpha.test") == "portal-alpha.test"

    # Verify bundled PSL ICANN section loads multi-label suffixes (tuple check: zero domain literals).
    icann_rules = tld_policy._load_psl_icann_rules()
    assert ("co", "uk") in icann_rules.exact

    # Verify multi-label exact, wildcard, and exception ICANN PSL rules using RFC 2606 .test names.
    synthetic_psl = (
        b"// ===BEGIN ICANN DOMAINS===\n"
        b"co.test\n"
        b"*.ck.test\n"
        b"!city.ck.test\n"
        b"// ===END ICANN DOMAINS===\n"
    )
    parsed = tld_policy._parse_psl_icann_section(synthetic_psl)
    assert tld_policy._match_psl_icann_registrable(("a", "alpha", "co", "test"), parsed) == "alpha.co.test"
    assert tld_policy._match_psl_icann_registrable(("b", "alpha", "co", "test"), parsed) == "alpha.co.test"
    assert tld_policy._match_psl_icann_registrable(("a", "beta", "co", "test"), parsed) == "beta.co.test"
    assert tld_policy._match_psl_icann_registrable(("co", "test"), parsed) is None
    assert tld_policy._match_psl_icann_registrable(("www", "city", "ck", "test"), parsed) == "city.ck.test"
    assert tld_policy._match_psl_icann_registrable(("www", "sub", "other", "ck", "test"), parsed) == "sub.other.ck.test"


def _high_risk_web_report(*, origin_host: str = "dl.portal-alpha.test", cashier: bool = False) -> dict[str, Any]:
    return {
        "meta": {
            "web_sideload_surface": {
                "anti_intercept": {"detected": not cashier},
                "clipboard_bridge": {"detected": not cashier, "coupled_attribution": not cashier},
                "dual_platform_trampoline": {
                    "android_apk_trigger": True,
                    "dual_platform_cooccurrence": not cashier,
                    "apk_urls": [f"https://{origin_host}/client.apk"],
                    "ios_urls": [],
                    "declared_apk_sha256s": [],
                },
                "business_dom_topology": {
                    "invite_only_auth_form": cashier,
                    "fund_cashier_topology": cashier,
                    "live_support_widget": cashier,
                    "trading_task_widget": False,
                },
            }
        },
        "endpoints": [{"kind": "url", "value": f"https://{origin_host}/landing"}],
    }


def _shell_apk_report(*, api_host: str = "api.portal-alpha.test", sample_sha: str | None = None) -> dict[str, Any]:
    sha = sample_sha or hashlib.sha256(b"synthetic-shell-apk").hexdigest()
    return {
        "package_name": "com.alpha.hybrid.loader",
        "meta": {
            "package_name": "com.alpha.hybrid.loader",
            "sample_sha256": sha,
            "is_hardened": True,
            "webview_signal_count": 2,
            "permissions": ["android.permission.REQUEST_INSTALL_PACKAGES"],
            "service_capabilities": [],
        },
        "findings": [],
        "leads": [],
        "endpoints": [{"kind": "url", "value": f"https://{api_host}/v1/config"}],
    }


def test_l2_shared_suffix_never_binds_and_l3_caps_at_review() -> None:
    web = _high_risk_web_report(origin_host="site-a.pages.dev", cashier=False)
    apk = _shell_apk_report(api_host="site-a.pages.dev")
    binding = verify_attribution_binding(web_report=web, apk_report=apk, declared_pair=True)
    assert binding.level is AttributionLevel.L3_DECLARED_UNVERIFIED

    res = assess_sideload(web_report=web, apk_report=apk, declared_pair=True)
    assert res["attribution"]["level"] == AttributionLevel.L3_DECLARED_UNVERIFIED.value
    assert res["primary"]["triggered"] is False
    assert res["review"]["triggered"] is True
    assert res["review"]["type"] == "sideload_dropper_hybrid"


def test_l2_exclusive_origin_and_l1_delivery_hash_trigger_primary() -> None:
    web_dropper = _high_risk_web_report(origin_host="dl.portal-alpha.test", cashier=False)
    apk_shell = _shell_apk_report(api_host="api.portal-alpha.test")
    res_l2 = assess_sideload(web_report=web_dropper, apk_report=apk_shell)
    assert res_l2["attribution"]["level"] == AttributionLevel.L2_EMBEDDED_ORIGIN_VERIFIED.value
    assert res_l2["attribution"]["matched_origins"] == ["portal-alpha.test"]
    assert res_l2["primary"]["triggered"] is True
    assert res_l2["primary"]["type"] == "sideload_dropper_hybrid"

    sha = apk_shell["meta"]["sample_sha256"]
    handoff = {
        "state": "completed",
        "source_archive": {"integrity_verified": True},
        "source_manifest": {
            "attachments": [
                {
                    "kind": "package",
                    "package_kind": "apk",
                    "complete": True,
                    "sha256": sha,
                    "validation": {"status": "passed", "reason_code": None},
                }
            ]
        },
    }
    web_cashier = _high_risk_web_report(origin_host="dl.other-host.test", cashier=True)
    res_l1 = assess_sideload(web_report=web_cashier, apk_report=apk_shell, handoff=handoff)
    assert res_l1["attribution"]["level"] == AttributionLevel.L1_DELIVERY_HASH_VERIFIED.value
    assert res_l1["primary"]["triggered"] is True
    assert res_l1["primary"]["type"] == "sideload_cashier_business"


def test_enterprise_intranet_oa_portal_never_false_triggers_primary_or_review() -> None:
    oa_web = {
        "meta": {
            "web_sideload_surface": {
                "anti_intercept": {"detected": False},
                "clipboard_bridge": {"detected": False, "coupled_attribution": False},
                "dual_platform_trampoline": {
                    "android_apk_trigger": True,
                    "dual_platform_cooccurrence": False,
                    "apk_urls": ["https://oa.corp-alpha.test/downloads/oa.apk"],
                    "ios_urls": [],
                    "declared_apk_sha256s": [],
                },
                "business_dom_topology": {
                    "invite_only_auth_form": False,
                    "fund_cashier_topology": False,
                    "live_support_widget": False,
                    "trading_task_widget": False,
                },
            }
        },
        "endpoints": [{"kind": "url", "value": "https://oa.corp-alpha.test/portal"}],
    }
    oa_apk = {
        "package_name": "com.example.oa.portal",
        "meta": {
            "package_name": "com.example.oa.portal",
            "sample_sha256": hashlib.sha256(b"synthetic-oa-apk").hexdigest(),
            "is_hardened": True,
            "webview_signal_count": 3,
            "permissions": ["android.permission.INTERNET"],
            "service_capabilities": [],
        },
        "findings": [{"id": "DEX-STRING-POOL-OPAQUE"}],
        "leads": [],
        "endpoints": [{"kind": "url", "value": "https://api.corp-alpha.test/sso"}],
    }
    res = assess_sideload(web_report=oa_web, apk_report=oa_apk)
    assert res["attribution"]["level"] == AttributionLevel.L2_EMBEDDED_ORIGIN_VERIFIED.value
    assert res["primary"]["triggered"] is False
    assert res["review"]["triggered"] is False


def test_m1_verified_exemption_short_circuits_both_heads_even_on_high_risk_page(
    tmp_path: Path,
) -> None:
    key, cert_der, cert_sha = _make_key_and_cert(kind="rsa")
    signed = _sign_zip_v2_v3(
        _build_unsigned_zip("com.example.oa.portal"),
        key,
        cert_der,
        include_v2=True,
        v2_apksigner_zero_tail=True,
    )
    apk_path = tmp_path / "oa_verified.apk"
    apk_path.write_bytes(signed)
    apk_sha = hashlib.sha256(signed).hexdigest()
    baseline = load_trusted_signer_baseline(
        seal_trusted_signer_baseline(
            {
                "schema_version": TRUSTED_BASELINE_SCHEMA,
                "model_scope": MODEL_SCOPE_POLICY,
                "entries": [
                    {
                        "vendor_id": "oa_pinned",
                        "display_name": "Pinned OA",
                        "package_names": ["com.example.oa.portal"],
                        "package_prefixes": [],
                        "trusted_cert_sha256s": [cert_sha],
                        "verification_status": "verified_signer_pin",
                    }
                ],
            }
        )
    )
    apk_rep = _shell_apk_report(api_host="api.portal-alpha.test", sample_sha=apk_sha)
    apk_rep["package_name"] = "com.example.oa.portal"
    apk_rep["meta"]["package_name"] = "com.example.oa.portal"
    web_rep = _high_risk_web_report(origin_host="dl.portal-alpha.test", cashier=False)

    res = assess_sideload(
        web_report=web_rep, apk_report=apk_rep, apk_path=apk_path, baseline=baseline
    )
    assert res["exemption"]["exempt"] is True
    assert res["primary"]["triggered"] is False
    assert res["primary"]["first_gate"] == "m1_scope_exempt"
    assert res["review"]["triggered"] is False
    assert res["review"]["first_gate"] == "m1_scope_exempt"


def test_redteam_m3_full_oa_portal_with_ios_helpdesk_and_self_update_never_triggers_primary() -> None:
    # P0-2 regression: Enterprise OA with .apk + iOS .mobileconfig + IT helpdesk button +
    # hardened WebView APK + REQUEST_INSTALL_PACKAGES self-update on same L2 corporate domain.
    oa_web = {
        "meta": {
            "web_sideload_surface": {
                "anti_intercept": {"detected": False},
                "clipboard_bridge": {"detected": False, "coupled_attribution": False},
                "dual_platform_trampoline": {
                    "android_apk_trigger": True,
                    "dual_platform_cooccurrence": True,
                    "apk_urls": ["https://oa.corp-alpha.test/app.apk"],
                    "ios_urls": ["https://oa.corp-alpha.test/mdm.mobileconfig"],
                    "declared_apk_sha256s": [],
                },
                "business_dom_topology": {
                    "invite_only_auth_form": False,
                    "fund_cashier_topology": False,
                    "live_support_widget": True,
                    "trading_task_widget": False,
                },
            }
        },
        "endpoints": [{"kind": "url", "value": "https://oa.corp-alpha.test/download"}],
    }
    oa_apk = {
        "package_name": "com.example.oa.portal",
        "meta": {
            "package_name": "com.example.oa.portal",
            "sample_sha256": hashlib.sha256(b"synthetic-full-oa").hexdigest(),
            "is_hardened": True,
            "webview_signal_count": 2,
            "permissions": ["android.permission.REQUEST_INSTALL_PACKAGES"],
            "component_totals": {"activity": 18, "service": 4},
        },
        "findings": [{"id": "DEX-STRING-POOL-OPAQUE"}],
        "leads": [],
        "endpoints": [{"kind": "url", "value": "https://api.corp-alpha.test/sso"}],
    }
    res = assess_sideload(web_report=oa_web, apk_report=oa_apk)
    assert res["attribution"]["level"] == AttributionLevel.L2_EMBEDDED_ORIGIN_VERIFIED.value
    assert res["primary"]["triggered"] is False


def test_redteam_m3_l1_integrity_and_l2_library_tier_exclusions() -> None:
    sha_a = hashlib.sha256(b"apk-a").hexdigest()
    sha_b = hashlib.sha256(b"apk-b").hexdigest()
    web = {
        "meta": {
            "web_sideload_surface": {
                "dual_platform_trampoline": {
                    "android_apk_trigger": True,
                    "declared_apk_sha256s": [sha_a],
                }
            }
        },
        "endpoints": [
            {
                "kind": "url",
                "value": "https://sdk.shared-lib.test/sdk.js",
                "enrichment": {"tier": "library-file"},
            }
        ],
    }
    apk = {
        "package_name": "com.alpha.hybrid.loader",
        "meta": {"sample_sha256": sha_b},
        "endpoints": [
            {
                "kind": "url",
                "value": "https://sdk.shared-lib.test/sdk.js",
                "enrichment": {"tier": "library-file"},
            }
        ],
    }
    # Contradictory verified_apk_sha256 != report sample_sha256 must NOT bind L1b,
    # and library-file endpoints must NOT bind L2.
    binding_bad_l1b = verify_attribution_binding(
        web_report=web, apk_report=apk, verified_apk_sha256=sha_a
    )
    assert binding_bad_l1b.level is AttributionLevel.NONE

    # Failed / unverified handoff archive must NOT grant L1a.
    bad_handoff = {
        "state": "failed",
        "source_archive": {"integrity_verified": False},
        "source_manifest": {
            "attachments": [
                {
                    "kind": "package",
                    "package_kind": "apk",
                    "complete": True,
                    "sha256": sha_b,
                    "validation": {"status": "passed", "reason_code": None},
                }
            ]
        },
    }
    binding_bad_handoff = verify_attribution_binding(
        web_report=web, apk_report=apk, handoff=bad_handoff
    )
    assert binding_bad_handoff.level is AttributionLevel.NONE


def test_redteam3_m3_e2e_enterprise_oa_no_primary_bounded_scan_and_sanitization() -> None:
    import time

    from fxapk.core import pipeline
    from fxapk.core.models import AnalysisConfig
    from fxapk.core.webctx import WebContext

    # P0-3 E2E regression: realistic enterprise intranet OA download page -> pipeline -> assess_sideload
    # must NEVER emit primary=True, even when component_totals is missing (coverage gap).
    oa_html = (
        "<!DOCTYPE html><html><body>"
        "<h2>企业内部 OA 下载中心</h2>"
        "<p>首次安装请允许安装未知来源应用</p>"
        '<a href="https://oa.corp-alpha.test/oa.apk">Android APK</a>'
        '<a href="https://oa.corp-alpha.test/oa.mobileconfig">iOS MDM</a>'
        '<button data-clipboard-text="sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855">复制校验码</button>'
        '<div class="online-support">联系客服</div>'
        '<script>const lang = new URLSearchParams(location.search).get("lang");</script>'
        "</body></html>"
    ).encode("utf-8")
    web_report_obj = pipeline.run(
        WebContext(AnalysisConfig(online=False), files={"web/oa.html": oa_html}),
        AnalysisConfig(online=False),
    )
    web_report_dict = {
        "meta": dict(web_report_obj.meta),
        "endpoints": [{"kind": ep.kind, "value": ep.value} for ep in web_report_obj.endpoints],
    }
    oa_apk_missing_comp = {
        "package_name": "com.example.corp.oa",
        "meta": {
            "package_name": "com.example.corp.oa",
            "sample_sha256": hashlib.sha256(b"synthetic-oa-missing-comp").hexdigest(),
            "is_hardened": True,
            "webview_signal_count": 2,
            "permissions": ["android.permission.REQUEST_INSTALL_PACKAGES"],
        },
        "findings": [],
        "leads": [],
        "endpoints": [{"kind": "url", "value": "https://api.corp-alpha.test/sso"}],
    }
    res_oa = assess_sideload(web_report=web_report_dict, apk_report=oa_apk_missing_comp)
    assert res_oa["attribution"]["level"] == AttributionLevel.L2_EMBEDDED_ORIGIN_VERIFIED.value
    assert "apk.cap_minimal_installer_dropper" not in res_oa["active_feature_names"]
    assert res_oa["primary"]["triggered"] is False

    # P1-6: Non-mapping handoff["analysis"] must be rejected; non-string package_name sanitized.
    sha_x = hashlib.sha256(b"apk-x").hexdigest()
    bad_analysis_handoff = {
        "schema_version": "fxfetch.analysis-handoff.v1",
        "analysis": "failed",
        "source_archive": {"integrity_verified": True},
        "source_manifest": {
            "attachments": [
                {
                    "kind": "package",
                    "package_kind": "apk",
                    "complete": True,
                    "sha256": sha_x,
                    "validation": {"status": "passed"},
                }
            ]
        },
    }
    b_bad = verify_attribution_binding(
        web_report={"meta": {}, "endpoints": []},
        apk_report={"meta": {"sample_sha256": sha_x}},
        handoff=bad_analysis_handoff,
    )
    assert b_bad.level is AttributionLevel.NONE

    res_san = assess_sideload(
        web_report={"meta": {}, "endpoints": []},
        apk_report={"package_name": {"secret_key": "raw_obj"}, "meta": {"package_name": 12345}},
    )
    assert res_san["package_name"] == ""

    # P1-4: 40,000 endpoints must stay strictly bounded and complete rapidly (< 0.8s).
    many_eps = [
        {"kind": "url", "value": f"https://sub{i}.host{i % 500}.portal-alpha.test/p"}
        for i in range(40_000)
    ]
    t0 = time.monotonic()
    res_big = assess_sideload(
        web_report={"meta": {}, "endpoints": many_eps},
        apk_report={"meta": {"sample_sha256": sha_x}, "endpoints": many_eps},
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 0.8, f"Correlator exceeded bounded CPU time: {elapsed:.3f}s"
    assert len(res_big["attribution"]["matched_origins"]) <= 64

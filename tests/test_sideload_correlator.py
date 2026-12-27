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
    res_l1 = assess_sideload(
        web_report=web_cashier,
        apk_report=apk_shell,
        handoff=handoff,
        trusted_stage_binding=True,
    )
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


@pytest.mark.wallclock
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


def test_handoff_v1_open_keys_enable_pure_spa_detection_with_empty_static_surface() -> None:
    sha = hashlib.sha256(b"synthetic-minimal-installer-apk").hexdigest()
    empty_web_report: dict[str, Any] = {
        "meta": {
            "web_sideload_surface": {
                "anti_intercept": {"detected": False},
                "clipboard_bridge": {"detected": False, "coupled_attribution": False},
                "dual_platform_trampoline": {
                    "android_apk_trigger": False,
                    "dual_platform_cooccurrence": False,
                    "apk_urls": [],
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
        "endpoints": [],
    }
    minimal_shell_apk: dict[str, Any] = {
        "package_name": "com.example.minimal.loader",
        "meta": {
            "package_name": "com.example.minimal.loader",
            "sample_sha256": sha,
            "permissions": ["android.permission.REQUEST_INSTALL_PACKAGES"],
            "component_totals": {"activity": 1},
            "service_capabilities": [],
        },
        "findings": [],
        "leads": [],
        "endpoints": [],
    }
    handoff: dict[str, Any] = {
        "schema_version": "fxfetch.analysis-handoff.v1",
        "state": "completed",
        "analysis": {"state": "completed", "online": False},
        "source_archive": {"integrity_verified": True},
        "source_manifest": {
            "entry_url": "https://spa.portal-alpha.test/",
            "attachments": [
                {
                    "kind": "package",
                    "package_kind": "apk",
                    "complete": True,
                    "sha256": sha,
                    "path": f"attachments/packages/{sha}.apk",
                    "validation": {"status": "passed", "reason_code": None},
                }
            ],
        },
        "rendered_visible_text": {
            "status": "captured",
            "source_url": "https://spa.portal-alpha.test/",
            "text": "安装前请先关闭纯净模式并无视风险继续安装，输入邀请码绑定充值通道与USDT充币地址。",
            "sha256": hashlib.sha256(b"spa").hexdigest(),
            "byte_length": 120,
            "char_length": 42,
            "truncated": False,
            "visible_controls": [
                {
                    "tag": "input",
                    "input_type": "text",
                    "name": "invite_code",
                    "placeholder": "请输入邀请码",
                    "form_index": 0,
                },
                {
                    "tag": "input",
                    "input_type": "text",
                    "name": "usdt_trc20",
                    "placeholder": "USDT充币地址",
                    "form_index": 0,
                },
            ],
            "visible_images": [],
        },
        "clipboard_writes": {
            "status": "captured",
            "events": [
                {
                    "seq": 1,
                    "source_api": "navigator.clipboard.writeText",
                    "trigger_phase": "auto_load",
                    "user_activation": False,
                    "payload_text": "INV-8899",
                    "payload_sha256": hashlib.sha256(b"INV-8899").hexdigest(),
                    "byte_length": 8,
                    "char_length": 8,
                    "truncated": False,
                    "url_param_overlap": False,
                    "document_url": "https://spa.portal-alpha.test/",
                    "frame_scope": "top",
                }
            ],
        },
        "download_triggers": {
            "status": "captured",
            "events": [
                {
                    "seq": 1,
                    "channel": "browser_attachment_stream",
                    "mechanism": "http_package_response",
                    "trigger_phase": "auto_load",
                    "target_url": "https://spa.portal-alpha.test/dl/app.apk",
                    "target_scheme": "https",
                    "package_kind": "apk",
                    "delivery_verified": True,
                    "attachment_sha256": sha,
                    "attachment_path": f"attachments/packages/{sha}.apk",
                    "unverified_reason": None,
                }
            ],
        },
    }

    res = assess_sideload(
        web_report=empty_web_report,
        apk_report=minimal_shell_apk,
        handoff=handoff,
        trusted_stage_binding=True,
    )
    assert res["attribution"]["level"] == AttributionLevel.L1_DELIVERY_HASH_VERIFIED.value
    assert "web.dropper_anti_intercept_guide" in res["active_feature_names"]
    assert "web.dropper_clipboard_invite_bridge" in res["active_feature_names"]
    assert "shared.ui_invite_only_auth_topology" in res["active_feature_names"]
    assert "shared.pay_cashier_or_usdt_topology" in res["active_feature_names"]
    assert res["primary"]["triggered"] is True


def test_handoff_v1_oa_portal_sha256_copy_and_unverified_handoff_safety() -> None:
    sha = hashlib.sha256(b"synthetic-oa-webview-apk").hexdigest()
    oa_apk: dict[str, Any] = {
        "package_name": "com.example.corp.oa",
        "analysis_status": "complete",
        "meta": {
            "package_name": "com.example.corp.oa",
            "sample_sha256": sha,
            "is_hardened": True,
            "webview_signal_count": 2,
            "permissions": ["android.permission.REQUEST_INSTALL_PACKAGES"],
            "component_totals": {"activity": 14},
            "service_capabilities": [],
        },
        "findings": [],
        "leads": [],
        "endpoints": [{"kind": "url", "value": "https://api.corp-alpha.test/sso"}],
    }
    oa_handoff: dict[str, Any] = {
        "schema_version": "fxfetch.analysis-handoff.v1",
        "state": "completed",
        "analysis": {"state": "completed", "online": False},
        "source_archive": {"integrity_verified": True},
        "source_manifest": {
            "entry_url": "https://oa.corp-alpha.test/portal",
            "attachments": [
                {
                    "kind": "package",
                    "package_kind": "apk",
                    "complete": True,
                    "sha256": sha,
                    "path": f"attachments/packages/{sha}.apk",
                    "validation": {"status": "passed", "reason_code": None},
                }
            ],
        },
        "rendered_visible_text": {
            "status": "captured",
            "source_url": "https://oa.corp-alpha.test/portal",
            "text": "企业 OA 客户端 v3.2 更新说明：修复日历同步问题，点击下方按钮复制 SHA-256 校验值。",
            "sha256": hashlib.sha256(b"oa").hexdigest(),
            "byte_length": 110,
            "char_length": 44,
            "truncated": False,
            "visible_controls": [
                {"tag": "button", "input_type": "button", "label": "复制 SHA-256", "form_index": -1}
            ],
            "visible_images": [],
        },
        "clipboard_writes": {
            "status": "captured",
            "events": [
                {
                    "seq": 1,
                    "source_api": "navigator.clipboard.writeText",
                    "trigger_phase": "user_gesture",
                    "user_activation": True,
                    "payload_text": f"sha256:{sha}",
                    "payload_sha256": hashlib.sha256(f"sha256:{sha}".encode()).hexdigest(),
                    "byte_length": 71,
                    "char_length": 71,
                    "truncated": False,
                    "url_param_overlap": False,
                    "document_url": "https://oa.corp-alpha.test/portal",
                    "frame_scope": "top",
                }
            ],
        },
        "download_triggers": {
            "status": "captured",
            "events": [
                {
                    "seq": 1,
                    "channel": "browser_attachment_stream",
                    "mechanism": "http_package_response",
                    "trigger_phase": "auto_load",
                    "target_url": "https://oa.corp-alpha.test/downloads/oa.apk",
                    "target_scheme": "https",
                    "package_kind": "apk",
                    "delivery_verified": True,
                    "attachment_sha256": sha,
                    "attachment_path": f"attachments/packages/{sha}.apk",
                    "unverified_reason": None,
                },
                {
                    "seq": 2,
                    "channel": "dom_download_anchor",
                    "mechanism": "anchor_download",
                    "trigger_phase": "observed_static",
                    "target_url": "https://oa.corp-alpha.test/downloads/oa.mobileconfig",
                    "target_scheme": "https",
                    "package_kind": "mobileconfig",
                    "delivery_verified": False,
                    "attachment_sha256": None,
                    "attachment_path": None,
                    "unverified_reason": "package_bytes_not_captured",
                },
            ],
        },
    }
    res_oa = assess_sideload(
        web_report={"analysis_status": "complete", "meta": {}, "endpoints": []},
        apk_report=oa_apk,
        handoff=oa_handoff,
        trusted_stage_binding=True,
    )
    assert res_oa["attribution"]["level"] == AttributionLevel.L1_DELIVERY_HASH_VERIFIED.value
    assert "web.dropper_clipboard_invite_bridge" not in res_oa["active_feature_names"]
    assert "shared.ui_enterprise_portal_clean_context" in res_oa["active_feature_names"]
    assert res_oa["primary"]["triggered"] is False
    assert res_oa["review"]["triggered"] is False

    # Unverified handoff must never inject open-key risk signals or L2 origins.
    tampered_handoff = {
        **oa_handoff,
        "source_archive": {"integrity_verified": False},
        "rendered_visible_text": {
            "status": "captured",
            "source_url": "https://oa.corp-alpha.test/portal",
            "text": "请关闭纯净模式并无视风险继续安装",
            "visible_controls": [],
            "visible_images": [],
        },
        "clipboard_writes": {
            "status": "captured",
            "events": [
                {
                    "source_api": "navigator.clipboard.writeText",
                    "trigger_phase": "auto_load",
                    "payload_text": "INV-9999",
                    "url_param_overlap": True,
                }
            ],
        },
    }
    res_tampered = assess_sideload(
        web_report={"analysis_status": "complete", "meta": {}, "endpoints": []},
        apk_report=oa_apk,
        handoff=tampered_handoff,
        trusted_stage_binding=True,
    )
    assert res_tampered["attribution"]["level"] == AttributionLevel.NONE.value
    assert "web.dropper_anti_intercept_guide" not in res_tampered["active_feature_names"]
    assert "web.dropper_clipboard_invite_bridge" not in res_tampered["active_feature_names"]
    assert res_tampered["primary"]["triggered"] is False


@pytest.mark.wallclock
def test_redteam_handoff_l2_anchor_spoof_oa_clipboard_words_and_redos_bounds() -> None:
    import time

    from fxapk.core._sideload_web_rules import extract_handoff_sideload_signals

    # P1-5: Unverified dom_download_anchor cannot spoof L2 origin matching.
    apk_rep = _shell_apk_report(api_host="api.victim-corp.test")
    spoof_handoff = {
        "schema_version": "fxfetch.analysis-handoff.v1",
        "state": "completed",
        "analysis": {"state": "completed", "online": False},
        "source_archive": {"integrity_verified": True},
        "source_manifest": {"entry_url": "https://attacker.unrelated.test/"},
        "download_triggers": {
            "status": "captured",
            "events": [
                {
                    "channel": "dom_download_anchor",
                    "mechanism": "anchor_download",
                    "target_url": "https://cdn.victim-corp.test/brochure.pdf",
                    "document_url": "https://attacker.unrelated.test/",
                    "delivery_verified": False,
                    "attachment_sha256": None,
                }
            ],
        },
    }
    binding = verify_attribution_binding(
        web_report={"meta": {}, "endpoints": []},
        apk_report=apk_rep,
        handoff=spoof_handoff,
    )
    assert binding.level is AttributionLevel.NONE

    # P1-6 & P1-10a: Benign OA English words, hyphenated SHA-256, SRI, CRC32, build tags,
    # and adversarial ReDoS whitespace strings never trigger clipboard_invite_bridge or hang.
    benign_payloads = [
        "Channel",
        "Chrome",
        "Changelog",
        "Invoice",
        "Reference",
        "Agreement",
        "CodeSign",
        "OA-2026",
        "v4.1.2",
        "build-20260401",
        "1a2b3c4d",
        "SHA-256: " + "a" * 64,
        "a" * 64 + " corp-oa.apk",
        "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        "sha256" + (" " * 4089) + "!",
    ]
    t0 = time.monotonic()
    for p in benign_payloads:
        sig = extract_handoff_sideload_signals(
            {
                "clipboard_writes": {
                    "status": "captured",
                    "events": [
                        {
                            "source_api": "navigator.clipboard.writeText",
                            "trigger_phase": "auto_load",
                            "payload_text": p,
                            "url_param_overlap": False,
                        }
                    ],
                }
            },
            has_static_apk_trigger=True,
        )
        assert sig.clipboard_invite_bridge is False, f"Benign payload falsely triggered clipboard bridge: {p!r}"
    assert time.monotonic() - t0 < 0.25


def test_p0_1_p2_1_tld_policy_fail_closed_numeric_ip_unknown_tlds_and_shared_sdks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Reject unknown TLDs (open "*" wildcard removed), numeric/octal/hex/shorthand IPs,
    # non-routable TLDs, placeholders, KNOWN_INFRA_EXACT subtrees, and shared SaaS/SDK domains.
    rejected_hosts = [
        "client.apk",
        "foo.nonexistent",
        "0177.0.0.1",
        "127.1",
        "0x7f.0.0.1",
        "2130706433",
        "0x7f.1",
        "evil.onion",
        "nas.home",
        "1.0.0.127.in-addr.arpa",
        "printer.localdomain",
        "sub.example.test",
        "widget.crisp.chat",
        "embed.tawk.to",
        "static.meiqia.com",  # leak-scan: allow L2 live-chat SaaS exclusion fixture
        "tb.53kf.com",  # leak-scan: allow L2 53KF SaaS exclusion fixture
        "cdn.livechatinc.com",  # leak-scan: allow L2 LiveChat SaaS exclusion fixture
        "widget.intercom.io",  # leak-scan: allow L2 Intercom SDK exclusion fixture
        "support.zendesk.com",  # leak-scan: allow L2 Zendesk helpdesk exclusion fixture
        "ysf.qiyukf.com",  # leak-scan: allow L2 Qiyu support SaaS exclusion fixture
        "chat.sobot.com",  # leak-scan: allow L2 Sobot SaaS exclusion fixture
        "im.easemob.com",  # leak-scan: allow L2 Easemob IM SDK exclusion fixture
        "api.rongcloud.cn",  # leak-scan: allow L2 RongCloud IM SDK exclusion fixture
        "err.umeng.com",  # leak-scan: allow L2 Umeng analytics exclusion fixture
        "checkout.stripe.com",  # leak-scan: allow L2 Stripe payment exclusion fixture
        "www.paypal.com",  # leak-scan: allow L2 PayPal payment exclusion fixture
        "pan.lanzn.com",  # leak-scan: allow L2 Lanzou shortlink domain exclusion fixture
        "pan.lanzouw.com",  # leak-scan: allow L2 Lanzou mirror regex exclusion fixture
        "sub.api.xmpush.xiaomi.com",  # leak-scan: allow L2 KNOWN_INFRA_EXACT subtree exclusion fixture
        "api.ip.sb",  # leak-scan: allow L2 classify_domain non-investigate echo exclusion fixture
        "the.com",  # leak-scan: allow L2 common-word SLD review-advice exclusion fixture
        "600000.sh",
        "www.webrtc.org",  # leak-scan: allow L2 protocol ID host exclusion fixture
        "%s.oss-cn-hangzhou.aliyuncs.com",  # leak-scan: allow L2 tenant bucket template exclusion fixture
    ]
    for host in rejected_hosts:
        assert tld_policy.exclusive_registrable_origin(host) is None, f"Must reject {host!r}"

    # Fail-closed when PSL ICANN, PSL private, or provider suffix tables fail to load.
    for target_attr, empty_val in (
        ("_load_psl_icann_rules", tld_policy._EMPTY_PSL_RULES),
        ("_load_psl_private_rules", tld_policy._EMPTY_PSL_RULES),
        ("_load_provider_suffix_tables", ((), ())),
    ):
        tld_policy.exclusive_registrable_origin.cache_clear()
        try:
            with monkeypatch.context() as mp:
                mp.setattr(tld_policy, target_attr, lambda val=empty_val: val)
                assert tld_policy.exclusive_registrable_origin("dl.portal-alpha.test") is None
        finally:
            tld_policy.exclusive_registrable_origin.cache_clear()

    assert tld_policy.exclusive_registrable_origin("dl.portal-alpha.test") == "portal-alpha.test"


def test_p0_1_p2_1_l2_scheme_requirement_and_anti_starvation() -> None:
    # kind == "domain" and schemeless kind == "url" (e.g. client.apk / uni.app) NEVER bind L2.
    web_domain_only = {
        "meta": {},
        "endpoints": [
            {"kind": "domain", "value": "portal-alpha.test"},
            {"kind": "url", "value": "client.apk"},
            {"kind": "url", "value": "uni.app"},
        ],
    }
    apk_domain_only = {
        "meta": {"sample_sha256": "c" * 64},
        "endpoints": [
            {"kind": "domain", "value": "portal-alpha.test"},
            {"kind": "url", "value": "client.apk"},
            {"kind": "url", "value": "uni.app"},
        ],
    }
    assert verify_attribution_binding(web_report=web_domain_only, apk_report=apk_domain_only).level is AttributionLevel.NONE

    # Unembedded external_packages and non-transport files in handoff NEVER bind L2.
    handoff_non_transport = {
        "schema_version": "fxfetch.analysis-handoff.v1",
        "state": "completed",
        "analysis": {"state": "completed"},
        "source_archive": {"integrity_verified": True},
        "source_manifest": {
            "entry_url": "https://unrelated-entry.test/",
            "attachments": [],
            "external_packages": [{"kind": "apk", "source_url": "https://api.portal-alpha.test/ext.apk"}],
            "files": [{"source_url": "https://api.portal-alpha.test/doc.pdf"}],
        },
    }
    apk_url_rep = {
        "meta": {"sample_sha256": "c" * 64},
        "endpoints": [{"kind": "url", "value": "https://api.portal-alpha.test/v1"}],
    }
    assert (
        verify_attribution_binding(
            web_report={"meta": {}, "endpoints": []},
            apk_report=apk_url_rep,
            handoff=handoff_non_transport,
        ).level
        is AttributionLevel.NONE
    )

    # 600 noisy CDN/SDK hosts before a real exclusive origin at position 600 MUST NOT starve it,
    # and trampoline apk_urls are scanned FIRST even with thousands of noisy endpoints.
    noisy_eps = [
        {"kind": "url", "value": f"https://sub{i}.pages.dev/asset.js"}
        for i in range(600)
    ]
    web_starve = {
        "meta": {
            "web_sideload_surface": {
                "dual_platform_trampoline": {
                    "apk_urls": ["https://dl.starve-check.test/app.apk"],
                    "ios_urls": [],
                }
            }
        },
        "endpoints": noisy_eps,
    }
    apk_starve = {
        "meta": {"sample_sha256": "d" * 64},
        "endpoints": noisy_eps + [{"kind": "url", "value": "https://api.starve-check.test/cfg"}],
    }
    binding_starve = verify_attribution_binding(web_report=web_starve, apk_report=apk_starve)
    assert binding_starve.level is AttributionLevel.L2_EMBEDDED_ORIGIN_VERIFIED
    assert binding_starve.matched_origins == ("starve-check.test",)


def test_p0_2_p1_7_p1_8_gates_framework_suppression_multi_apk_and_sanitization() -> None:
    from fxapk.core._sideload_web_rules import extract_handoff_sideload_signals
    from fxapk.core.apk_sig_verify import ApkSignatureVerification

    sha_a = hashlib.sha256(b"pkg-a").hexdigest()
    sha_b = hashlib.sha256(b"pkg-b").hexdigest()

    # P1-7: Optional/coupon/recommend/promo_code inputs must NOT trigger invite_only_auth_form.
    benign_controls_handoff = {
        "rendered_visible_text": {
            "status": "captured",
            "source_url": "https://shop.corp-alpha.test/login",
            "text": "登录或注册",
            "visible_controls": [
                {"tag": "input", "input_type": "text", "name": "username", "form_index": 0},
                {"tag": "input", "input_type": "password", "name": "password", "form_index": 0},
                {"tag": "input", "input_type": "text", "name": "recommend", "placeholder": "推荐商品", "form_index": 0},
                {"tag": "input", "input_type": "text", "name": "promo_code", "placeholder": "优惠码", "form_index": 0},
                {"tag": "input", "input_type": "text", "name": "invite_code", "placeholder": "邀请码（选填）", "form_index": 0},
                {"tag": "input", "input_type": "text", "name": "referral", "placeholder": "Optional referral code", "form_index": 0},
            ],
            "visible_images": [],
        }
    }
    hsig_benign = extract_handoff_sideload_signals(benign_controls_handoff)
    assert hsig_benign.invite_only_auth_form is False

    # P1-7: Multi-APK download_triggers isolation by target_apk_sha256.
    multi_apk_handoff = {
        "download_triggers": {
            "status": "captured",
            "events": [
                {
                    "channel": "browser_attachment_stream",
                    "package_kind": "apk",
                    "attachment_sha256": sha_b,
                    "target_url": "https://dl.portal-alpha.test/pkg_b.apk",
                }
            ],
        }
    }
    hsig_a = extract_handoff_sideload_signals(multi_apk_handoff, target_apk_sha256=sha_a)
    assert hsig_a.android_apk_trigger is False
    hsig_b = extract_handoff_sideload_signals(multi_apk_handoff, target_apk_sha256=sha_b)
    assert hsig_b.android_apk_trigger is True

    # P0-2: Unhardened cross-platform framework apps must NOT fire f1, while hardened ones still do.
    for extra_meta in (
        {"js_framework": "Flutter"},
        {"flutter_detected": True},
        {"app_framework": {"identified": True, "name": "react_native"}},
        {"app_framework": "uni-app"},
        {"dex_string_pool": {"total_strings": 4500}},
    ):
        fw_apk = {
            "package_name": "com.example.framework.app",
            "analysis_status": "complete",
            "meta": {
                "sample_sha256": sha_a,
                "permissions": ["android.permission.REQUEST_INSTALL_PACKAGES"],
                "component_totals": {"activity": 1},
                **extra_meta,
            },
            "endpoints": [{"kind": "url", "value": "https://api.portal-alpha.test/v1"}],
        }
        res_fw = assess_sideload(
            web_report=_high_risk_web_report(origin_host="dl.portal-alpha.test", cashier=False),
            apk_report=fw_apk,
        )
        assert "apk.cap_minimal_installer_dropper" not in res_fw["active_feature_names"]

    # P2-3: media_projection_service fires f2.
    mp_apk = _shell_apk_report(api_host="api.portal-alpha.test", sample_sha=sha_a)
    mp_apk["meta"]["service_capabilities"] = ["media_projection_service"]
    res_mp = assess_sideload(
        web_report=_high_risk_web_report(origin_host="dl.portal-alpha.test", cashier=False),
        apk_report=mp_apk,
    )
    assert "apk.cap_vpn_or_accessibility_takeover" in res_mp["active_feature_names"]

    # P0-2: APK-side cashier + IM + takeover + SMS on a clean direct-APK-only web page
    # MUST NOT fire f11/f12 and MUST short-circuit at web_risk_plane_absent!
    benign_direct_web = {
        "analysis_status": "complete",
        "meta": {
            "web_sideload_surface": {
                "anti_intercept": {"detected": False},
                "clipboard_bridge": {"coupled_attribution": False},
                "dual_platform_trampoline": {
                    "android_apk_trigger": True,
                    "dual_platform_cooccurrence": False,
                    "apk_urls": ["https://dl.portal-alpha.test/app.apk"],
                    "ios_urls": [],
                },
                "business_dom_topology": {
                    "invite_only_auth_form": False,
                    "fund_cashier_topology": False,
                    "live_support_widget": False,
                    "trading_task_widget": False,
                },
            }
        },
        "endpoints": [{"kind": "url", "value": "https://dl.portal-alpha.test/"}],
    }
    heavy_apk = {
        "package_name": "com.example.heavy.sdk",
        "analysis_status": "complete",
        "meta": {
            "sample_sha256": sha_a,
            "is_hardened": True,
            "webview_signal_count": 3,
            "permissions": [
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.RECEIVE_SMS",
            ],
            "service_capabilities": ["vpn_service"],
            "fourth_party_payment_count": 2,
            "self_hosted_im_channel_count": 2,
        },
        "findings": [{"id": "DEX-STRING-POOL-OPAQUE"}],
        "leads": [
            {"category": "FOURTH_PARTY_PAYMENT", "value": "pay"},
            {"category": "SELF_HOSTED_IM", "value": "im"},
        ],
        "endpoints": [{"kind": "url", "value": "https://api.portal-alpha.test/v1"}],
    }
    res_no_web_risk = assess_sideload(web_report=benign_direct_web, apk_report=heavy_apk)
    assert "shared.pay_cashier_or_usdt_topology" not in res_no_web_risk["active_feature_names"]
    assert "shared.ui_live_support_or_im_channel" not in res_no_web_risk["active_feature_names"]
    assert res_no_web_risk["primary"]["triggered"] is False
    assert res_no_web_risk["primary"]["first_gate"] == "web_risk_plane_absent"
    assert res_no_web_risk["review"]["triggered"] is False
    assert res_no_web_risk["review"]["first_gate"] == "web_risk_plane_absent"

    # P0-2: Pure-SPA clean Enterprise OA (f9=0, f8=1, f12=1, complete coverage, L2) activates f17
    # and abstains at BOTH primary and review; incomplete coverage never activates f17.
    spa_oa_web = {
        "analysis_status": "complete",
        "meta": {
            "web_sideload_surface": {
                "anti_intercept": {"detected": False},
                "clipboard_bridge": {"coupled_attribution": False},
                "dual_platform_trampoline": {
                    "android_apk_trigger": False,
                    "dual_platform_cooccurrence": True,
                    "apk_urls": [],
                    "ios_urls": [],
                },
                "business_dom_topology": {
                    "invite_only_auth_form": False,
                    "fund_cashier_topology": False,
                    "live_support_widget": True,
                    "trading_task_widget": False,
                },
            }
        },
        "endpoints": [{"kind": "url", "value": "https://oa.corp-alpha.test/spa"}],
    }
    spa_oa_apk = {
        "package_name": "com.example.corp.oa",
        "analysis_status": "complete",
        "meta": {
            "package_name": "com.example.corp.oa",
            "sample_sha256": sha_a,
            "is_hardened": True,
            "webview_signal_count": 2,
            "permissions": ["android.permission.REQUEST_INSTALL_PACKAGES"],
            "component_totals": {"activity": 2},
        },
        "findings": [{"id": "DEX-STRING-POOL-OPAQUE"}],
        "endpoints": [{"kind": "url", "value": "https://api.corp-alpha.test/sso"}],
    }
    res_spa_oa = assess_sideload(web_report=spa_oa_web, apk_report=spa_oa_apk)
    assert "shared.ui_enterprise_portal_clean_context" in res_spa_oa["active_feature_names"]
    assert res_spa_oa["primary"]["triggered"] is False
    assert res_spa_oa["review"]["triggered"] is False

    res_partial_oa = assess_sideload(
        web_report={**spa_oa_web, "analysis_status": "partial"},
        apk_report=spa_oa_apk,
    )
    assert "shared.ui_enterprise_portal_clean_context" not in res_partial_oa["active_feature_names"]

    # P1-8: L1a requires verified bytes OR trusted_stage_binding=True, and never trusts external_packages.
    valid_handoff_a = {
        "schema_version": "fxfetch.analysis-handoff.v1",
        "state": "completed",
        "analysis": {"state": "completed"},
        "source_archive": {"integrity_verified": True},
        "source_manifest": {
            "attachments": [
                {
                    "kind": "package",
                    "package_kind": "apk",
                    "complete": True,
                    "sha256": sha_a,
                    "validation": {"status": "passed"},
                }
            ],
            "external_packages": [
                {
                    "kind": "apk",
                    "complete": True,
                    "validated": True,
                    "sha256": sha_b,
                }
            ],
        },
    }
    apk_rep_a = _shell_apk_report(api_host="api.other.test", sample_sha=sha_a)
    apk_rep_b = _shell_apk_report(api_host="api.other.test", sample_sha=sha_b)
    web_unrelated = _high_risk_web_report(origin_host="dl.unrelated.test", cashier=True)

    assert (
        verify_attribution_binding(
            web_report=web_unrelated, apk_report=apk_rep_a, handoff=valid_handoff_a
        ).level
        is AttributionLevel.NONE
    )
    assert (
        verify_attribution_binding(
            web_report=web_unrelated,
            apk_report=apk_rep_a,
            handoff=valid_handoff_a,
            verified_apk_sha256=sha_a,
        ).level
        is AttributionLevel.L1_DELIVERY_HASH_VERIFIED
    )
    assert (
        verify_attribution_binding(
            web_report=web_unrelated,
            apk_report=apk_rep_b,
            handoff=valid_handoff_a,
            trusted_stage_binding=True,
        ).level
        is AttributionLevel.NONE
    )

    # P0-8 / P1-8: Sanitization strips C0/C1/lone-surrogates; mismatched sig never overrides pkg_name.
    dirty_apk = _shell_apk_report(api_host="api.portal-alpha.test", sample_sha=sha_a)
    dirty_apk["package_name"] = "com.example.\x85bad\ud800pkg"
    dirty_apk["meta"]["package_name"] = "com.example.\x85bad\ud800pkg"
    mismatched_sig = ApkSignatureVerification(
        verified=True,
        verified_schemes=("v2",),
        signer_cert_sha256="e" * 64,
        is_debug_cert=False,
        signed_package_name="com.spoofed.other",
        sample_sha256=sha_b,
        reason_code="verified",
        all_verified_signer_sha256s=("e" * 64,),
    )
    res_san_sig = assess_sideload(
        web_report=web_unrelated,
        apk_report=dirty_apk,
        sig_verification=mismatched_sig,
    )
    assert res_san_sig["package_name"] == "com.example.badpkg"


def test_p2_2_artifact_rejects_non_monotone_tie_thresholds() -> None:
    import json
    from pathlib import Path

    from fxapk.calibration.artifact import CalibratedModelError, parse_unsigned_artifact

    weights_path = (
        Path(__file__).resolve().parents[1]
        / "fxapk"
        / "rules"
        / "sideload_dual_plane_weights.v1.json"
    )
    raw = json.loads(weights_path.read_text(encoding="utf-8"))
    raw.pop("artifact_sha256", None)
    raw["heads"]["primary"]["min_runner_up_margin_bp"] = 0
    raw["heads"]["primary"]["min_score_threshold_bp"] = [0, 60000, 50000]
    with pytest.raises(CalibratedModelError, match="^invalid_tie_thresholds$"):
        parse_unsigned_artifact(raw)

    raw["heads"]["primary"]["min_score_threshold_bp"] = [0, 60000, 60000]
    raw["heads"]["primary"]["min_benign_margin_bp"] = [0, 40000, 30000]
    with pytest.raises(CalibratedModelError, match="^invalid_tie_thresholds$"):
        parse_unsigned_artifact(raw)

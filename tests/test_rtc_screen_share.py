"""跨平台 WebRTC 屏幕共享与商业 RTC 调证分析器测试。"""

from __future__ import annotations

import json

import pytest

import fxapk.core.sideload_trust as sideload_trust
from fxapk.analyzers.rtc_screen_share import RtcScreenShareAnalyzer
from fxapk.analyzers.sdk_fingerprint import SdkFingerprintAnalyzer
from fxapk.core.models import (
    AnalysisConfig,
    CertInfo,
    Component,
    ComponentSet,
    Confidence,
    LeadCategory,
    Severity,
)
from fxapk.core import pipeline
from fxapk.core.redact import is_redacted_turn_credential_value, redact_value
from fxapk.core.sideload_trust import (
    MODEL_SCOPE_POLICY,
    TRUSTED_BASELINE_SCHEMA,
    TrustedSignerBaseline,
    TrustedSignerEntry,
)
from fxapk.core.webctx import WebContext
from fxapk.report.digest import build_digest
from fxapk.report.json import to_dict
from fxapk.report.letters import _NON_RECIPIENT_MARKERS, build_letters
from tests.conftest import FakeContext

# 合成测试常量（非真实凭据 / 仅 RFC 2606 & RFC 5737 保留地址）
_AGORA_HEX = "9f4c2b8e1a7d5063c8b4e2f9103a7d5c"
_ZEGO_SIGN_HEX = "9f4c2b8e1a7d5063c8b4e2f9103a7d5c6e2f8a1b4c9d3e7f5a0b2c4d6e8f1a3b"
_NERTC_HEX = "7a3e91c4d8b2056fa19e4c73b82d6f10"
_VOLC_HEX = "65a9f2c8d1b4e7039a2f4c18"
_LIVEKIT_TOKEN = "APIsyntheticLiveKit2026"
_RONG_TOKEN = "rcSyntheticKey2026"
_TRTC_ID = "1400765432"
_ZEGO_ID = "1987654321"
_TURN_DOMAIN = "turn.relay.example"
_TURN_IP = "198.51.100.42"
_TURN_USER = "synthetic_turn_user"
_TURN_PASS = "synthetic_turn_pass_2026"
_HAR_TURN_DOMAIN = "media-turn.example.test"


def _make_har(body_text: str, url: str = "https://web-rtc.example.test/config.js") -> bytes:
    har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {"method": "GET", "url": url},
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/javascript",
                            "text": body_text,
                        },
                    },
                }
            ],
        }
    }
    return json.dumps(har).encode("utf-8")


def test_commercial_rtc_providers_apk_extraction() -> None:
    manifest_xml = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.rtc">'
        "<application>"
        '<meta-data android:name="trtc_sdk_app_id" android:value="@string/trtc_sdk_app_id" />'
        f'<meta-data android:name="rongcloud_app_key" android:value="{_RONG_TOKEN}" />'
        "</application>"
        "</manifest>"
    )
    strings_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        "<resources>"
        f'<string name="trtc_sdk_app_id">{_TRTC_ID}</string>'
        "</resources>"
    ).encode("utf-8")
    assets_cfg = json.dumps(
        {
            "sdk": "im.zego.zegoexpress.ZegoExpressEngine",
            "zego_app_id": _ZEGO_ID,
            "zego_app_sign": _ZEGO_SIGN_HEX,
            "volc_rtc_app_id": _VOLC_HEX,
            "livekit_api_key": _LIVEKIT_TOKEN,
            "livekit_url": "wss://lk.relay.example.test",
        }
    ).encode("utf-8")
    js_bundle = (
        "import 'com.netease.lava.nertc';\n"
        f'const cfg = {{ nertc_app_key: "{_NERTC_HEX}" }};\n'
    ).encode("utf-8")
    ctx = FakeContext(
        package_name="com.demo.rtc",
        manifest_xml=manifest_xml,
        dex_strings=[
            "io.agora.rtc.RtcEngine",
            f'RtcEngine.create(context, "{_AGORA_HEX}", handler)',
            "cn.rongcloud.rtc.RCRTCEngine",
            "com.ss.bytertc.engine.RTCEngine",
            "io.livekit.android.LiveKit",
        ],
        files={
            "res/values/strings.xml": strings_xml,
            "assets/rtc_config.json": assets_cfg,
            "assets/nertc.mjs": js_bundle,
        },
    )

    res = RtcScreenShareAnalyzer().analyze(ctx)
    values = {lead.value: lead for lead in res.leads}

    expected = {
        f"agora:app_id={_AGORA_HEX}": "上海兆言网络科技有限公司（声网 Agora）",
        f"trtc:sdk_app_id={_TRTC_ID}": "深圳市腾讯计算机系统有限公司（腾讯云实时音视频 TRTC）",
        f"zego:app_id={_ZEGO_ID}": "深圳市即构科技有限公司（ZEGO 即构）",
        f"zego:app_sign={_ZEGO_SIGN_HEX}": "深圳市即构科技有限公司（ZEGO 即构）",
        f"rongcloud_rtc:app_key={_RONG_TOKEN}": "北京云中融信网络科技有限公司（融云）",
        f"netease_nertc:app_key={_NERTC_HEX}": "杭州网易质云科技有限公司（网易云信）",
        f"volc_rtc:app_id={_VOLC_HEX}": "北京火山引擎科技有限公司（火山引擎 RTC）",
        f"livekit:api_key={_LIVEKIT_TOKEN}": "LiveKit 服务运营方 / 自托管信令服务器归属云厂商或 IDC",
        "livekit:signaling_url=wss://lk.relay.example.test": "LiveKit 服务运营方 / 自托管信令服务器归属云厂商或 IDC",
    }
    for key_val, recipient in expected.items():
        assert key_val in values
        lead = values[key_val]
        assert lead.category is LeadCategory.CONFIG_KEY
        assert lead.advice == "建议调证"
        assert lead.confidence is Confidence.HIGH
        assert lead.where_to_request == recipient
        assert not any(m in lead.where_to_request for m in _NON_RECIPIENT_MARKERS)
        assert len(lead.evidence_to_obtain) >= 3

    # LiveKit signaling_url 同时产出 Endpoint(kind="domain")，由 pipeline 统一提升为 DOMAIN 线索
    ep_values = {ep.value: ep for ep in res.endpoints}
    assert "lk.relay.example.test" in ep_values
    assert ep_values["lk.relay.example.test"].kind == "domain"
    assert all(lead.category not in (LeadCategory.DOMAIN, LeadCategory.IP) for lead in res.leads)


def test_agora_md5_and_placeholder_false_positive_rejection() -> None:
    empty_md5 = "d41d8cd98f00b204e9800998ecf8427e"
    seq_hex = "0123456789abcdef0123456789abcdef"
    repeat_hex = "abcd" * 8
    zero_hex = "0" * 32
    ctx_no_agora = FakeContext(
        dex_strings=[
            f'app_id = "{_AGORA_HEX}"',
            f'file_md5 = "{_AGORA_HEX}"',
            f'checksum = "{empty_md5}"',
        ],
    )
    res_no_ctx = RtcScreenShareAnalyzer().analyze(ctx_no_agora)
    assert res_no_ctx.leads == []

    ctx_bad_vals = FakeContext(
        dex_strings=[
            "io.agora.rtc.RtcEngine",
            f'file_md5 = "{_AGORA_HEX}"',
            f'sha256_hash = "{_AGORA_HEX}"',
            f'agora_app_id = "{empty_md5}"',
            f'agora_app_id = "{seq_hex}"',
            f'agora_app_id = "{repeat_hex}"',
            f'agora_app_id = "{zero_hex}"',
            f'md5_digest; RtcEngine.create(ctx, "{empty_md5}", cb)',
        ],
    )
    res_bad = RtcScreenShareAnalyzer().analyze(ctx_bad_vals)
    assert res_bad.leads == []

    ctx_valid = FakeContext(
        dex_strings=[
            "io.agora.rtc.RtcEngine",
            f'RtcEngine.create(ctx, "{_AGORA_HEX}", cb)',
        ],
    )
    res_valid = RtcScreenShareAnalyzer().analyze(ctx_valid)
    assert [lead.value for lead in res_valid.leads] == [f"agora:app_id={_AGORA_HEX}"]


def test_commercial_rtc_letters_eligibility() -> None:
    ctx = FakeContext(
        dex_strings=[
            "io.agora.rtc.RtcEngine",
            f'agora_app_id = "{_AGORA_HEX}"',
            "com.tencent.trtc.TRTCCloud",
            f"sdkAppId: {_TRTC_ID}",
            "im.zego.zegoexpress.ZegoExpressEngine",
            f'ZegoEngineProfile({_ZEGO_ID}, "{_ZEGO_SIGN_HEX}")',
        ],
        files={
            "assets/ice.json": json.dumps(
                {
                    "iceServers": [
                        {
                            "urls": f"turns:{_TURN_DOMAIN}:5349",
                            "username": _TURN_USER,
                            "credential": _TURN_PASS,
                        }
                    ]
                }
            ).encode("utf-8"),
        },
    )
    report = pipeline.run(ctx, ctx.config)
    report_dict = to_dict(report)
    rendered = build_letters(report_dict)
    by_target = {item["target"]: item for item in rendered}

    assert f"agora:app_id={_AGORA_HEX}" in by_target
    assert by_target[f"agora:app_id={_AGORA_HEX}"]["recipient"] == "上海兆言网络科技有限公司（声网 Agora）"
    assert f"trtc:sdk_app_id={_TRTC_ID}" in by_target
    assert by_target[f"trtc:sdk_app_id={_TRTC_ID}"]["recipient"] == "深圳市腾讯计算机系统有限公司（腾讯云实时音视频 TRTC）"
    assert f"zego:app_id={_ZEGO_ID}" in by_target
    assert by_target[f"zego:app_id={_ZEGO_ID}"]["recipient"] == "深圳市即构科技有限公司（ZEGO 即构）"
    raw_turn_val = f"webrtc_turn:{_TURN_DOMAIN}={_TURN_USER}:{_TURN_PASS}"
    assert raw_turn_val in by_target
    assert by_target[raw_turn_val]["target"] == raw_turn_val
    assert "[REDACTED]" not in by_target[raw_turn_val]["body_md"]
    assert _TURN_PASS.replace("_", "\\_") in by_target[raw_turn_val]["body_md"]

    # 预脱敏的 webrtc_turn=[REDACTED] 不得生成调证函
    redacted_report = {
        "leads": [
            {
                "category": "BACKEND_CREDENTIAL",
                "value": f"webrtc_turn:{_TURN_DOMAIN}=[REDACTED]",
                "advice": "建议调证",
                "where_to_request": "TURN 中继服务器所属云厂商 / IDC",
                "evidence_to_obtain": ["云租户实名 KYC"],
            }
        ]
    }
    assert build_letters(redacted_report) == []


def test_private_turn_endpoint_promotion_and_redaction_parity() -> None:
    ice_cfg = {
        "iceServers": [
            {"urls": "stun:stun.l.google.com:19302"},  # leak-scan: allow public STUN filter test
            {"urls": "stun:stun.services.mozilla.com:3478"},  # leak-scan: allow public STUN filter test
            {"urls": "stun:stun.cloudflare.com:3478"},  # leak-scan: allow public STUN filter test
            {
                "urls": [f"turns:{_TURN_DOMAIN}:5349?transport=tcp", f"turn:{_TURN_IP}:3478"],
                "username": _TURN_USER,
                "credential": _TURN_PASS,
            },
        ]
    }
    ctx = FakeContext(
        package_name="com.demo.turn.takeover",
        permissions=["android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION"],
        dex_strings=[
            "im.zego.zegoexpress.ZegoExpressEngine",
            f'zego_app_sign = "{_ZEGO_SIGN_HEX}"',
            "MediaProjectionManager",
        ],
        files={"assets/webrtc.json": json.dumps(ice_cfg).encode("utf-8")},
    )

    # 先验证分析器自身不直产 DOMAIN/IP Lead，仅产 Endpoint
    raw_res = RtcScreenShareAnalyzer().analyze(ctx)
    assert all(lead.category not in (LeadCategory.DOMAIN, LeadCategory.IP) for lead in raw_res.leads)
    ep_map = {ep.value: ep for ep in raw_res.endpoints}
    assert _TURN_DOMAIN in ep_map and ep_map[_TURN_DOMAIN].kind == "domain"
    assert ep_map[_TURN_DOMAIN].enrichment["rtc_protocol"] == "turns"
    assert ep_map[_TURN_DOMAIN].enrichment["rtc_port"] == 5349
    assert _TURN_IP in ep_map and ep_map[_TURN_IP].kind == "ip"
    assert ep_map[_TURN_IP].enrichment["rtc_protocol"] == "turn"
    assert ep_map[_TURN_IP].enrichment["rtc_port"] == 3478
    assert "stun.l.google.com" not in ep_map  # leak-scan: allow public STUN filter test
    assert "stun.services.mozilla.com" not in ep_map  # leak-scan: allow public STUN filter test
    assert "stun.cloudflare.com" not in ep_map  # leak-scan: allow public STUN filter test
    assert raw_res.meta["rtc_screen_share"]["public_stun_filtered_count"] == 3

    # 再验证全链路 pipeline：Endpoint 提升为 DOMAIN/IP Lead，且原值 vs digest 脱敏边界严格成立
    report = pipeline.run(ctx, ctx.config)
    report_dict = to_dict(report)
    lead_pairs = {(l["category"], l["value"]) for l in report_dict["leads"]}
    raw_turn_domain_cred = f"webrtc_turn:{_TURN_DOMAIN}={_TURN_USER}:{_TURN_PASS}"
    raw_zego_sign = f"zego:app_sign={_ZEGO_SIGN_HEX}"

    assert ("DOMAIN", _TURN_DOMAIN) in lead_pairs
    assert ("IP", _TURN_IP) in lead_pairs
    assert ("BACKEND_CREDENTIAL", raw_turn_domain_cred) in lead_pairs
    assert ("CONFIG_KEY", raw_zego_sign) in lead_pairs

    # redact_value 单测校验
    redacted_turn = redact_value("BACKEND_CREDENTIAL", raw_turn_domain_cred)
    assert redacted_turn == f"webrtc_turn:{_TURN_DOMAIN}=[REDACTED]"
    assert is_redacted_turn_credential_value(redacted_turn)
    assert not is_redacted_turn_credential_value(raw_turn_domain_cred)

    # 默认 digest（redact=True）遮蔽 TURN 凭据和 ZEGO AppSign；rtc_screen_share 投影无密文
    digest_redacted = build_digest(report_dict, redact=True)
    digest_blob = json.dumps(digest_redacted, ensure_ascii=False)
    assert _TURN_PASS not in digest_blob
    assert _TURN_USER not in digest_blob
    assert _ZEGO_SIGN_HEX not in digest_blob
    assert f"webrtc_turn:{_TURN_DOMAIN}=[REDACTED]" in digest_blob
    assert "zego:app_sign=[REDACTED]" in digest_blob
    assert digest_redacted["rtc_screen_share"]["private_ice_relay_count"] == 2
    assert digest_redacted["rtc_screen_share"]["turn_credential_count"] == 2
    assert digest_redacted["rtc_screen_share"]["public_stun_filtered_count"] == 3
    assert digest_redacted["rtc_screen_share"]["takeover_finding_emitted"] is True

    # digest --no-redact 恢复原值
    digest_raw = build_digest(report_dict, redact=False)
    digest_raw_blob = json.dumps(digest_raw, ensure_ascii=False)
    assert raw_turn_domain_cred in digest_raw_blob
    assert raw_zego_sign in digest_raw_blob


def test_web_context_html_js_mjs_and_har_integration() -> None:
    html_doc = (
        "<!doctype html><html><body><script>"
        "navigator.mediaDevices.getDisplayMedia({video: true});"
        "const pc = new RTCPeerConnection({iceServers: [{urls: 'stun:stun.l.google.com:19302'}]});"  # leak-scan: allow public STUN filter test
        "</script></body></html>"
    ).encode("utf-8")
    mjs_doc = (
        "import TRTC from 'trtc-js-sdk';\n"
        f"const client = TRTC.createClient({{ mode: 'rtc', sdkAppId: {_TRTC_ID} }});\n"
    ).encode("utf-8")
    har_js = (
        f'const agoraAppId = "{_AGORA_HEX}";\n'
        f"const ice = {{ urls: 'turns:{_HAR_TURN_DOMAIN}:5349', username: 'synthetic_har_u', credential: 'synthetic_har_pass_2026' }};\n"
    )
    ctx = WebContext(
        config=AnalysisConfig(online=False),
        origin="rtc-web.example.test",
        files={
            "web/index.html": html_doc,
            "web/share.mjs": mjs_doc,
            "web/capture.har": _make_har(har_js),
        },
    )

    res = RtcScreenShareAnalyzer().analyze(ctx)
    lead_vals = {lead.value for lead in res.leads}
    assert f"agora:app_id={_AGORA_HEX}" in lead_vals
    assert f"trtc:sdk_app_id={_TRTC_ID}" in lead_vals
    assert f"webrtc_turn:{_HAR_TURN_DOMAIN}=synthetic_har_u:synthetic_har_pass_2026" in lead_vals
    assert any(loc.startswith("web/capture.har#") for loc in res.evidence_inputs)
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" and f.severity is Severity.HIGH for f in res.findings)

    # 全链路 Web pipeline 验证（requires=[] 放行 + bind_result + DOMAIN 线索提升）
    report = pipeline.run(ctx, ctx.config)
    status_by_name = {s["name"]: s["status"] for s in report.analyzer_status}
    assert status_by_name["rtc_screen_share"] == "ran"
    assert any(
        lead.category is LeadCategory.DOMAIN and lead.value == _HAR_TURN_DOMAIN
        for lead in report.leads
    )


def test_takeover_finding_compound_branches() -> None:
    # (a) 无线调试配对诱导 + 屏幕共享
    ctx_wd = FakeContext(
        permissions=["android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION"],
        dex_strings=["MediaProjectionManager", "请打开开发者选项中的无线调试，并告知6位配对码"],
    )
    res_wd = RtcScreenShareAnalyzer().analyze(ctx_wd)
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" and f.severity is Severity.HIGH for f in res_wd.findings)

    # (a2) adb pair + RTC
    ctx_adb = FakeContext(
        dex_strings=["io.agora.rtc.RtcEngine", "adb pair 198.51.100.7:37123"],
    )
    res_adb = RtcScreenShareAnalyzer().analyze(ctx_adb)
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in res_adb.findings)

    # (c1) RTC + MediaProjection + BIND_ACCESSIBILITY_SERVICE
    ctx_a11y = FakeContext(
        permissions=[
            "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
        ],
        dex_strings=["io.agora.rtc.RtcEngine", "MediaProjectionManager"],
    )
    res_a11y = RtcScreenShareAnalyzer().analyze(ctx_a11y)
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in res_a11y.findings)

    # (c2) RTC + MediaProjection + >=2 条高特异性远程接管话术
    ctx_cues = FakeContext(
        components=ComponentSet(
            services=[Component(name="com.demo.ScreenShareService", exported=False, kind="service")]
        ),
        dex_strings=[
            "com.tencent.trtc.TRTCCloud",
            "请点击开启屏幕共享以继续",
            "远程协助期间可启用黑屏遮罩",
        ],
    )
    res_cues = RtcScreenShareAnalyzer().analyze(ctx_cues)
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in res_cues.findings)


def test_benign_meeting_app_zero_false_positive() -> None:
    ctx = FakeContext(
        package_name="com.benign.meeting.example",
        permissions=["android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION"],
        manifest_xml=(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.benign.meeting.example">'
            '<application><service android:name=".MeetService" android:foregroundServiceType="mediaProjection" /></application>'
            "</manifest>"
        ),
        dex_strings=[
            "io.agora.rtc.RtcEngine",
            f'agora_app_id = "{_AGORA_HEX}"',
            "MediaProjectionManager",
            "stun:stun.l.google.com:19302",  # leak-scan: allow public STUN filter test
            "stun:stun.services.mozilla.com:3478",  # leak-scan: allow public STUN filter test
        ],
    )

    res = RtcScreenShareAnalyzer().analyze(ctx)
    assert any(lead.value == f"agora:app_id={_AGORA_HEX}" for lead in res.leads)
    assert res.findings == []
    assert res.meta["rtc_screen_share"]["takeover_finding_emitted"] is False
    assert res.meta["rtc_screen_share"]["public_stun_filtered_count"] == 2


def test_official_sealed_signer_baseline_suppresses_takeover(monkeypatch: pytest.MonkeyPatch) -> None:
    pinned_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    baseline = TrustedSignerBaseline(
        schema_version=TRUSTED_BASELINE_SCHEMA,
        model_scope=MODEL_SCOPE_POLICY,
        baseline_sha256="0" * 64,
        entries=(
            TrustedSignerEntry(
                vendor_id="official_meeting_example",
                display_name="Official Meeting Example",
                package_names=("com.official.meeting.example",),
                package_prefixes=(),
                trusted_cert_sha256s=frozenset({pinned_sha}),
                verification_status="verified_signer_pin",
            ),
        ),
    )
    monkeypatch.setattr(sideload_trust, "load_trusted_signer_baseline", lambda: baseline)

    base_kwargs = {
        "package_name": "com.official.meeting.example",
        "permissions": [
            "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
        ],
        "dex_strings": ["io.agora.rtc.RtcEngine", "MediaProjectionManager"],
    }
    cert_meta = {
        "subject": "CN=Official Meeting Example",
        "issuer": "CN=Official Meeting Example",
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2035-01-01T00:00:00Z",
    }
    ctx_official = FakeContext(
        **base_kwargs,
        certificates=[CertInfo(sha256=pinned_sha, is_debug=False, schemes=["v2", "v3"], **cert_meta)],
    )
    res_official = RtcScreenShareAnalyzer().analyze(ctx_official)
    assert res_official.findings == []
    assert res_official.meta["rtc_screen_share"]["official_signer_suppressed"] is True

    # 签名不匹配或 debug 证书不得豁免
    ctx_impostor = FakeContext(
        **base_kwargs,
        certificates=[CertInfo(sha256="ff" * 32, is_debug=False, schemes=["v2"], **cert_meta)],
    )
    res_impostor = RtcScreenShareAnalyzer().analyze(ctx_impostor)
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in res_impostor.findings)
    assert res_impostor.meta["rtc_screen_share"]["official_signer_suppressed"] is False


def test_sdk_fingerprint_populates_new_rtc_sdks() -> None:
    ctx = FakeContext(
        dex_strings=[
            "io.agora.rtc.RtcEngine",
            "com.tencent.trtc.TRTCCloud",
            "im.zego.zegoexpress.ZegoExpressEngine",
            "com.netease.lava.nertc.NERtcEx",
            "com.ss.bytertc.engine.RTCEngine",
            "io.livekit.android.LiveKit",
        ],
    )
    res = SdkFingerprintAnalyzer().analyze(ctx)
    sdks = set(res.meta.get("sdks", []))
    assert "声网 RTC (Agora RTC)" in sdks
    assert "腾讯云实时音视频 (Tencent TRTC)" in sdks
    assert "即构音视频 (ZEGO Express RTC)" in sdks
    assert "网易云信音视频 (NetEase NERTC)" in sdks
    assert "火山引擎音视频 (VolcEngine RTC)" in sdks
    assert "LiveKit RTC (LiveKit)" in sdks
    assert res.meta["sdk_categories"]["rtc"] == 6


def test_native_so_and_bounded_budget() -> None:
    so_payload = (
        b"\x7fELF\x00\x00turns:so-turn.example.test:5349\x00"
        + "请开启无线调试并输入配对码".encode("utf-8")
        + b"\x00adb pair 203.0.113.9:41234\x00"
    )
    ctx = FakeContext(
        native_libs=["lib/arm64-v8a/libcustom_rtc_bridge.so"],
        files={
            "lib/arm64-v8a/libcustom_rtc_bridge.so": so_payload,
            "assets/oversize.json": b"{}",
        },
        declared_sizes={"assets/oversize.json": 10 * 1024 * 1024},
    )
    res = RtcScreenShareAnalyzer().analyze(ctx)
    assert any(ep.value == "so-turn.example.test" and ep.kind == "domain" for ep in res.endpoints)
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in res.findings)
    assert res.meta.get("rtc_screen_share_budget_exhausted") is True

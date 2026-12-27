"""跨平台 WebRTC 屏幕共享与商业 RTC 调证分析器测试与红队回归用例。"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

import fxapk.core.apk_sig_verify as apk_sig_verify
import fxapk.core.sideload_trust as sideload_trust
from fxapk.analyzers.rtc_screen_share import RtcScreenShareAnalyzer
from fxapk.core import pipeline
from fxapk.core.apk_sig_verify import ApkSignatureVerification
from fxapk.core.models import (
    AnalysisConfig,
    CertInfo,
    Component,
    ComponentSet,
    Confidence,
    LeadCategory,
    Severity,
)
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
            f'io.agora.rtc.RtcEngine.create(context, "{_AGORA_HEX}", handler)',
            "cn.rongcloud.rtc.RCRTCEngine",
            "com.ss.bytertc.engine.ByteRTCEngine",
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
            f'genericClient.join("{_AGORA_HEX}", "room")',
        ],
    )
    assert RtcScreenShareAnalyzer().analyze(ctx_no_agora).leads == []

    ctx_bad_vals = FakeContext(
        dex_strings=[
            "io.agora.rtc.RtcEngine",
            f'file_md5 = "{_AGORA_HEX}"',
            f'sha256_hash = "{_AGORA_HEX}"',
            f'agora_app_id = "{empty_md5}"',
            f'agora_app_id = "{seq_hex}"',
            f'agora_app_id = "{repeat_hex}"',
            f'agora_app_id = "{zero_hex}"',
            f'RtcEngine.create(ctx, "{_AGORA_HEX}", cb) // md5 checksum',
            f'md5_digest; RtcEngine.create(ctx, "{empty_md5}", cb)',
        ],
    )
    assert RtcScreenShareAnalyzer().analyze(ctx_bad_vals).leads == []

    ctx_valid = FakeContext(
        dex_strings=[
            f'agoraClient.join("{_AGORA_HEX}", "room", null)',
        ],
    )
    res_valid = RtcScreenShareAnalyzer().analyze(ctx_valid)
    assert [lead.value for lead in res_valid.leads] == [f"agora:app_id={_AGORA_HEX}"]


def test_cross_file_md5_and_timestamp_zero_false_positive() -> None:
    """红队回归 #2：全局 SDK 上下文不得污染无关文件中的通用 app_id / 时间戳；libliteavsdk 单体不得激活 TRTC。"""
    ctx = FakeContext(
        native_libs=["lib/arm64-v8a/libliteavsdk.so"],
        dex_strings=[
            "io.agora.rtc.RtcEngine",
            "com.tencent.trtc.TRTCCloud",
            'TRTCCloud {"created_at": 1600123456, "updatedAt": 1400654321, "timestamp": 1600777888}',
        ],
        files={
            "assets/unrelated_meta.json": json.dumps(
                {
                    "app_id": _AGORA_HEX,
                    "created_at": 1600123456,
                    "time": 1400888999,
                    "sdkAppId": 1400112233,
                }
            ).encode("utf-8"),
        },
    )
    res = RtcScreenShareAnalyzer().analyze(ctx)
    assert res.leads == []

    # 仅带 libliteavsdk.so 不得激活 trtc
    ctx_liteav = FakeContext(
        native_libs=["lib/arm64-v8a/libliteavsdk.so"],
        files={"assets/live.json": b'{"room": 1400555666}'},
    )
    res_liteav = RtcScreenShareAnalyzer().analyze(ctx_liteav)
    assert res_liteav.leads == []
    assert "trtc" not in res_liteav.meta.get("rtc_screen_share", {}).get("providers", [])


def test_rongcloud_rcrtcengine_does_not_trigger_volc_rtc() -> None:
    """红队回归 #2：融云 RCRTCEngine 不得误触发 volc_rtc。"""
    ctx = FakeContext(
        dex_strings=[
            f'cn.rongcloud.rtc.RCRTCEngine; const app_id = "{_VOLC_HEX}";',
        ],
    )
    res = RtcScreenShareAnalyzer().analyze(ctx)
    providers = res.meta.get("rtc_screen_share", {}).get("providers", [])
    assert "rongcloud_rtc" in providers
    assert "volc_rtc" not in providers
    assert not any(l.value.startswith("volc_rtc:") for l in res.leads)


def test_commercial_rtc_letters_eligibility() -> None:
    ctx = FakeContext(
        dex_strings=[
            f'io.agora.rtc.RtcEngine; agora_app_id = "{_AGORA_HEX}"',
            f"com.tencent.trtc.TRTCCloud sdkAppId: {_TRTC_ID}",
            f'im.zego.zegoexpress.ZegoEngineProfile({_ZEGO_ID}, "{_ZEGO_SIGN_HEX}")',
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
            "远程协助控制",
        ],
        files={"assets/webrtc.json": json.dumps(ice_cfg).encode("utf-8")},
    )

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

    report = pipeline.run(ctx, ctx.config)
    report_dict = to_dict(report)
    lead_pairs = {(l["category"], l["value"]) for l in report_dict["leads"]}
    raw_turn_domain_cred = f"webrtc_turn:{_TURN_DOMAIN}={_TURN_USER}:{_TURN_PASS}"
    raw_zego_sign = f"zego:app_sign={_ZEGO_SIGN_HEX}"

    assert ("DOMAIN", _TURN_DOMAIN) in lead_pairs
    assert ("IP", _TURN_IP) in lead_pairs
    assert ("BACKEND_CREDENTIAL", raw_turn_domain_cred) in lead_pairs
    assert ("CONFIG_KEY", raw_zego_sign) in lead_pairs

    redacted_turn = redact_value("BACKEND_CREDENTIAL", raw_turn_domain_cred)
    assert redacted_turn == f"webrtc_turn:{_TURN_DOMAIN}=[REDACTED]"
    assert is_redacted_turn_credential_value(redacted_turn)
    assert not is_redacted_turn_credential_value(raw_turn_domain_cred)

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

    digest_raw = build_digest(report_dict, redact=False)
    digest_raw_blob = json.dumps(digest_raw, ensure_ascii=False)
    assert raw_turn_domain_cred in digest_raw_blob
    assert raw_zego_sign in digest_raw_blob


def test_web_context_html_js_mjs_and_har_integration() -> None:
    html_doc = (
        "<!doctype html><html><body><p>客服远程指导入口</p><script>"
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

    report = pipeline.run(ctx, ctx.config)
    status_by_name = {s["name"]: s["status"] for s in report.analyzer_status}
    assert status_by_name["rtc_screen_share"] == "ran"
    assert any(
        lead.category is LeadCategory.DOMAIN and lead.value == _HAR_TURN_DOMAIN
        for lead in report.leads
    )


def test_takeover_finding_compound_branches() -> None:
    ctx_wd = FakeContext(
        permissions=["android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION"],
        dex_strings=["MediaProjectionManager", "请打开开发者选项中的无线调试，并告知6位配对码"],
    )
    res_wd = RtcScreenShareAnalyzer().analyze(ctx_wd)
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" and f.severity is Severity.HIGH for f in res_wd.findings)

    ctx_adb = FakeContext(
        dex_strings=["io.agora.rtc.RtcEngine", "adb pair 198.51.100.7:37123"],
    )
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in RtcScreenShareAnalyzer().analyze(ctx_adb).findings)

    ctx_a11y = FakeContext(
        permissions=[
            "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
        ],
        dex_strings=["io.agora.rtc.RtcEngine", "MediaProjectionManager"],
    )
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in RtcScreenShareAnalyzer().analyze(ctx_a11y).findings)

    ctx_cues = FakeContext(
        components=ComponentSet(
            services=[Component(name="com.demo.ScreenShareService", exported=False, kind="service")]
        ),
        dex_strings=[
            "com.tencent.trtc.TRTCCloud",
            "请先关闭纯净模式再继续",
            "远程期间可启用黑屏遮罩",
        ],
    )
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in RtcScreenShareAnalyzer().analyze(ctx_cues).findings)


def test_enterprise_meeting_app_turns_and_ui_strings_zero_fp() -> None:
    """红队回归 #3：正规会议/OA App（含自建企业 turns:、开启屏幕共享、打开支付宝等 UI 文本）零误报。"""
    ice_cfg = {
        "iceServers": [
            {"urls": "stun:stun.l.google.com:19302"},  # leak-scan: allow public STUN filter test
            {"urls": "stun:stun.services.mozilla.com:3478"},  # leak-scan: allow public STUN filter test
            {
                "urls": "turns:meet-turn.corp.example:5349",
                "username": "synthetic_corp_u",
                "credential": "synthetic_corp_pass_2026",
            },
        ]
    }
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
            "开启屏幕共享",
            "打开屏幕共享",
            "共享您的屏幕",
            "打开支付宝",
            "打开微信支付",
        ],
        files={"assets/meet_ice.json": json.dumps(ice_cfg).encode("utf-8")},
    )

    res = RtcScreenShareAnalyzer().analyze(ctx)
    assert any(lead.value == f"agora:app_id={_AGORA_HEX}" for lead in res.leads)
    assert any(ep.value == "meet-turn.corp.example" for ep in res.endpoints)
    assert res.findings == []
    assert res.meta["rtc_screen_share"]["takeover_finding_emitted"] is False
    assert res.meta["rtc_screen_share"]["public_stun_filtered_count"] == 2


def test_official_sealed_signer_baseline_layer1_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """红队回归 #8：无已验签 APK 字节、test_signer_reason 非空或包名不匹配时必须 fail-closed。"""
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

    apk_stub = tmp_path / "official.apk"
    apk_stub.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    base_kwargs = {
        "package_name": "com.official.meeting.example",
        "permissions": [
            "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
        ],
        "dex_strings": ["io.agora.rtc.RtcEngine", "MediaProjectionManager"],
    }
    cert = CertInfo(
        sha256=pinned_sha,
        is_debug=False,
        schemes=["v2", "v3"],
        subject="CN=Official Meeting Example",
        issuer="CN=Official Meeting Example",
        not_before="2025-01-01T00:00:00Z",
        not_after="2035-01-01T00:00:00Z",
    )

    # 1) 无 apk_path 时即使 ctx.certificates() 匹配也必须 fail-closed（不得豁免）
    res_no_apk = RtcScreenShareAnalyzer().analyze(FakeContext(**base_kwargs, certificates=[cert]))
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in res_no_apk.findings)
    assert res_no_apk.meta["rtc_screen_share"]["official_signer_suppressed"] is False

    # 2) 已验签 APK + 包名一致 + 无 test_signer_reason → 豁免
    def _mk_sig(**overrides: object) -> ApkSignatureVerification:
        base = {
            "verified": True,
            "verified_schemes": ("v2",),
            "signer_cert_sha256": pinned_sha,
            "is_debug_cert": False,
            "signed_package_name": "com.official.meeting.example",
            "sample_sha256": "0" * 64,
            "reason_code": "verified",
            "all_verified_signer_sha256s": (pinned_sha,),
            "signed_split_name": None,
            "test_signer_reason": None,
        }
        base.update(overrides)
        return ApkSignatureVerification(**base)  # type: ignore[arg-type]

    monkeypatch.setattr(apk_sig_verify, "verify_apk_v2_v3_signature", lambda _p: _mk_sig())
    ctx_ok = FakeContext(**base_kwargs, apk_path=str(apk_stub))
    setattr(ctx_ok, "sample_sha256", "0" * 64)
    res_ok = RtcScreenShareAnalyzer().analyze(ctx_ok)
    assert res_ok.findings == []
    assert res_ok.meta["rtc_screen_share"]["official_signer_suppressed"] is True

    # 2b) 缺少或不一致的 sample_sha256 → 不得豁免
    res_missing_sha = RtcScreenShareAnalyzer().analyze(FakeContext(**base_kwargs, apk_path=str(apk_stub)))
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in res_missing_sha.findings)
    assert res_missing_sha.meta["rtc_screen_share"]["official_signer_suppressed"] is False

    ctx_wrong_sha = FakeContext(**base_kwargs, apk_path=str(apk_stub))
    setattr(ctx_wrong_sha, "sample_sha256", "f" * 64)
    res_wrong_sha = RtcScreenShareAnalyzer().analyze(ctx_wrong_sha)
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in res_wrong_sha.findings)
    assert res_wrong_sha.meta["rtc_screen_share"]["official_signer_suppressed"] is False

    # 3) test_signer_reason 非空 → 携带匹配 sample_sha256，确保真调用验签器且不豁免
    verify_calls = 0

    def _mk_verifier(**overrides: object):
        def _verify(_p: object) -> ApkSignatureVerification:
            nonlocal verify_calls
            verify_calls += 1
            return _mk_sig(**overrides)

        return _verify

    monkeypatch.setattr(apk_sig_verify, "verify_apk_v2_v3_signature", _mk_verifier(test_signer_reason="aosp_test_signer"))
    ctx_test_signer = FakeContext(**base_kwargs, apk_path=str(apk_stub))
    setattr(ctx_test_signer, "sample_sha256", "0" * 64)
    res_test_signer = RtcScreenShareAnalyzer().analyze(ctx_test_signer)
    assert verify_calls == 1
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in res_test_signer.findings)
    assert res_test_signer.meta["rtc_screen_share"]["official_signer_suppressed"] is False

    # 4) signed_package_name 缺失或不一致 → 携带匹配 sample_sha256，确保真调用验签器且不豁免
    monkeypatch.setattr(apk_sig_verify, "verify_apk_v2_v3_signature", _mk_verifier(signed_package_name=None))
    ctx_missing_pkg = FakeContext(**base_kwargs, apk_path=str(apk_stub))
    setattr(ctx_missing_pkg, "sample_sha256", "0" * 64)
    res_missing_pkg = RtcScreenShareAnalyzer().analyze(ctx_missing_pkg)
    assert verify_calls == 2
    assert any(f.id == "RTC-SCREEN-SHARE-TAKEOVER" for f in res_missing_pkg.findings)
    assert res_missing_pkg.meta["rtc_screen_share"]["official_signer_suppressed"] is False


@pytest.mark.wallclock
def test_redos_xml_and_ice_uri_linear_time() -> None:
    """红队回归 #1：16 KB 畸形 <string 与 turn: 输入必须在亚秒内线性完成。"""
    malformed_xml = "<string " + ('a="b" ' * 2700)
    malformed_ice = "turn:" + ("a-" * 8000) + "example"
    ctx = FakeContext(
        files={
            "assets/malformed.xml": malformed_xml.encode("utf-8"),
            "assets/malformed.js": malformed_ice.encode("utf-8"),
        },
    )
    t0 = time.perf_counter()
    res = RtcScreenShareAnalyzer().analyze(ctx)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5
    assert res.leads == []


def test_explicit_candidate_budget_survives_260_generic_stuffing() -> None:
    """红队回归 #4：260 条通用/裸候选不得挤掉显式 agora_app_id，且需置 budget_exhausted。"""
    dex = [f"TRTCCloud {1400000000 + i}" for i in range(260)]
    dex.append(f'agora_app_id = "{_AGORA_HEX}"')
    res = RtcScreenShareAnalyzer().analyze(FakeContext(dex_strings=dex))
    lead_vals = {l.value for l in res.leads}
    assert f"agora:app_id={_AGORA_HEX}" in lead_vals
    assert res.meta.get("rtc_screen_share_budget_exhausted") is True


def test_har_json_not_double_scanned_and_bounded_read_coverage() -> None:
    """红队回归 #6：.har.json 仅经 web_har 解码不重复直扫；cap 拒绝与 I/O 失败分账。"""
    har_js = f'const agoraAppId = "{_AGORA_HEX}";'
    ctx = WebContext(
        config=AnalysisConfig(online=False),
        origin="har-json.example.test",
        files={"web/session.har.json": _make_har(har_js)},
    )
    res = RtcScreenShareAnalyzer().analyze(ctx)
    agora_leads = [l for l in res.leads if l.value == f"agora:app_id={_AGORA_HEX}"]
    assert len(agora_leads) == 1
    assert all(ev.location.startswith("web/session.har.json#") for ev in agora_leads[0].source_refs)
    assert any(loc.startswith("web/session.har.json#") for loc in res.evidence_inputs)

    # 区分 read_file_bounded 的 cap 拒绝（budget_exhausted）与 I/O 异常（read_failed）
    class _BoundedCtx(FakeContext):
        def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
            if path == "assets/cap.json":
                return (None, "declared_over_cap")
            if path == "assets/corrupt.json":
                return (None, "io_error")
            return (self.read_file(path), None)

    cap_ctx = _BoundedCtx(files={"assets/cap.json": b"{}"})
    cap_res = RtcScreenShareAnalyzer().analyze(cap_ctx)
    assert cap_res.meta.get("rtc_screen_share_budget_exhausted") is True
    assert "rtc_screen_share_read_failed" not in cap_res.meta

    io_ctx = _BoundedCtx(files={"assets/corrupt.json": b"{}"})
    io_res = RtcScreenShareAnalyzer().analyze(io_ctx)
    assert io_res.meta.get("rtc_screen_share_read_failed") == 1
    assert "rtc_screen_share_budget_exhausted" not in io_res.meta


def test_redact_lowercase_category_and_multiline_turn_credential() -> None:
    """红队回归 #7：小写 backend_credential 与含换行 TURN 凭据均必须完整脱敏。"""
    multiline = f"webrtc_turn:{_TURN_DOMAIN}={_TURN_USER}:line1\n{_TURN_PASS}"
    assert redact_value("backend_credential", multiline) == f"webrtc_turn:{_TURN_DOMAIN}=[REDACTED]"
    assert redact_value("  BACKEND_CREDENTIAL ", multiline) == f"webrtc_turn:{_TURN_DOMAIN}=[REDACTED]"

    digest = build_digest(
        {
            "meta": {},
            "leads": [
                {
                    "category": "backend_credential",
                    "value": multiline,
                    "advice": "建议调证",
                    "where_to_request": "TURN 中继服务器所属云厂商 / IDC",
                    "evidence_to_obtain": ["连接日志"],
                }
            ],
            "findings": [],
            "endpoints": [],
        },
        redact=True,
    )
    blob = json.dumps(digest, ensure_ascii=False)
    assert _TURN_PASS not in blob
    assert _TURN_USER not in blob
    assert f"webrtc_turn:{_TURN_DOMAIN}=[REDACTED]" in blob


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


def test_codex_pr2_ice_uri_context_punycode_and_boundary() -> None:
    ctx_js = FakeContext(
        files={
            "assets/cfg.js": (
                b"const x={turn:settings.turnUrl, stun:cfg.stunUrl};\n"
                b'const ok = "turn:relay.xn--p1ai:3478?transport=udp";\n'
                b'const bad = "turn:relay.example.test_bad:3478";\n'
                b"const slash = turns://slash.example.test:5349;\n"
            ),
        },
        dex_strings=["turn:dex-puny.xn--p1ai:3478"],
    )
    res = RtcScreenShareAnalyzer().analyze(ctx_js)
    ep_map = {ep.value: ep for ep in res.endpoints}
    assert ep_map.get("settings.turnurl") is None
    assert ep_map.get("cfg.stunurl") is None
    assert ep_map.get("relay.xn") is None
    assert ep_map.get("relay.example.test") is None
    assert ep_map.get("relay.xn--p1ai") is not None
    assert ep_map["relay.xn--p1ai"].enrichment.get("rtc_port") == 3478
    assert ep_map.get("dex-puny.xn--p1ai") is not None
    assert ep_map.get("slash.example.test") is not None


def test_codex_pr2_turn_dynamic_expr_and_concat_rejected() -> None:
    js = (
        'const a = {urls: "turn:turn.example.test:3478", username: cfg.username, credential: cfg.password};\n'
        'const b = {urls: "turn:turn.example.test:3478", username: "lit_u", credential: "part1" + part2};\n'
        'const c = {urls: "turn:turn.example.test:3478", username: `u_${id}`, credential: "lit_p"};\n'
    ).encode("utf-8")
    res = RtcScreenShareAnalyzer().analyze(FakeContext(files={"assets/ice.js": js}))
    assert not any(ld.category is LeadCategory.BACKEND_CREDENTIAL for ld in res.leads)
    assert any(ep.value == "turn.example.test" for ep in res.endpoints)


def test_codex_pr2_agora_call_arg_positions_strict() -> None:
    tok = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    ctx = FakeContext(
        dex_strings=[
            f'agoraClient.join(appId, "room", "{tok}", 0)',
            f'rtcEngine.joinChannel("{tok}", "room", "", 0)',
            f'AgoraRTC.createClient({{mode: "rtc", secret: "{tok}"}})',
            f'RtcEngine.create(ctx, "not-32-hex", "{tok}")',
            f'agoraClient.init("{_AGORA_HEX}")',
        ]
    )
    res = RtcScreenShareAnalyzer().analyze(ctx)
    assert {ld.value for ld in res.leads} == {f"agora:app_id={_AGORA_HEX}"}


def test_codex_pr2_manifest_metadata_unresolved_resource_skipped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fxapk.analyzers.rtc_screen_share as rtc_mod
    from fxapk.core.arsc_strings import ResourceStringTable

    manifest_xml = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.res">'
        "<application>"
        '<meta-data android:name="trtc_sdk_app_id" android:resource="2131234567" />'
        '<meta-data android:name="agora_app_id" android:value="@string/missing_agora" />'
        '<meta-data android:name="zego_app_id" android:resource="2131234568" />'
        "</application>"
        "</manifest>"
    )
    table = ResourceStringTable(
        by_id={},
        by_name={},
        entries=(),
        typed_by_id={2131234568: _ZEGO_ID},
        typed_type_by_id={2131234568: "integer"},
        arsc_read_failed=True,
        arsc_oversize_skipped=True,
    )
    monkeypatch.setattr(rtc_mod, "extract_resource_strings", lambda _ctx: table)
    res = RtcScreenShareAnalyzer().analyze(FakeContext(manifest_xml=manifest_xml))
    assert {ld.value for ld in res.leads} == {f"zego:app_id={_ZEGO_ID}"}
    assert res.meta.get("rtc_screen_share_read_failed") == 1
    assert res.meta.get("rtc_screen_share_budget_exhausted") is True


def test_codex_pr2_bare_trtc_excludes_unrelated_key() -> None:
    ctx = FakeContext(
        dex_strings=[
            f"TRTCCloud sdkAppId:1400234567 userId:{_TRTC_ID}",
            'TRTCCloud {"roomId": 1400999888}',
        ]
    )
    res = RtcScreenShareAnalyzer().analyze(ctx)
    assert {ld.value for ld in res.leads} == {"trtc:sdk_app_id=1400234567"}


def test_codex_pr2_loopback_downgraded_and_ipv6_and_livekit_count_and_paired_proto() -> None:
    global_v6 = "2001:1::1"  # leak-scan: allow RFC 7723 PCP anycast synthetic global IPv6 fixture
    ctx = FakeContext(
        dex_strings=[
            'LIVEKIT_URL="ws://127.0.0.1:7880"',
            'turn:u1:p1@127.0.0.1:3478',
            'turn:[2001:db8::42]:3478',
            f"turns:ug:pg@[{global_v6}]:5349",
            "stun:paired.example.test",
            "turns:paired.example.test:5349",
        ],
        files={
            "assets/v6.json": b'{"urls":"turn:[2001:db8::42]:3478","username":"u6","credential":"p6"}',
        },
    )
    res = RtcScreenShareAnalyzer().analyze(ctx)
    by_val = {ld.value: ld for ld in res.leads}
    assert by_val["livekit:signaling_url=ws://127.0.0.1:7880"].advice == "待核"
    assert by_val["webrtc_turn:127.0.0.1=u1:p1"].advice == "待核"
    assert by_val["webrtc_turn:2001:db8::42=u6:p6"].advice == "待核"
    assert by_val[f"webrtc_turn:{global_v6}=ug:pg"].advice == "建议调证"

    ep_map = {ep.value: ep for ep in res.endpoints}
    assert ep_map["2001:db8::42"].kind == "ip"
    assert ep_map["2001:db8::42"].is_private is True
    assert ep_map[global_v6].kind == "ip"
    assert ep_map[global_v6].is_private is False
    paired_enr = ep_map["paired.example.test"].enrichment
    assert paired_enr.get("rtc_protocol") == "stun"
    assert "rtc_port" not in paired_enr

    # LiveKit-only sample must NOT increment private_ice_relay_count
    lk_res = RtcScreenShareAnalyzer().analyze(
        FakeContext(files={"assets/lk.env": b'LIVEKIT_URL="wss://lk-only.example.test:7880"'})
    )
    assert lk_res.meta["rtc_screen_share"]["private_ice_relay_count"] == 0
    assert any(ep.value == "lk-only.example.test" for ep in lk_res.endpoints)


@pytest.mark.wallclock
def test_codex_pr2_bulk_string_tier_dup_evidence_takeover_rtc_ev_and_caps() -> None:
    bulk = ("x" * 2400) + ' "turns:bulk-turn.example.test:5349"'
    ctx = FakeContext(
        dex_strings=[bulk, "RTCPeerConnection", "adb pair 198.51.100.7:37123"],
        files={
            f"assets/f{i:02d}.js": (
                f'const agora_app_id = "{_AGORA_HEX}";\n'
                'const ice = {urls: "turn:dup-turn.example.test:3478", username: "du", credential: "dp"};\n'
            ).encode("utf-8")
            for i in range(10)
        },
    )
    res = RtcScreenShareAnalyzer().analyze(ctx)
    ep_map = {ep.value: ep for ep in res.endpoints}
    assert ep_map["bulk-turn.example.test"].enrichment.get("tier") == "bulk-string"

    by_val = {ld.value: ld for ld in res.leads}
    assert len(by_val[f"agora:app_id={_AGORA_HEX}"].source_refs) == 8
    assert len(by_val["webrtc_turn:dup-turn.example.test=du:dp"].source_refs) == 8

    finding = next(f for f in res.findings if f.id == "RTC-SCREEN-SHARE-TAKEOVER")
    assert any("RTCPeerConnection" in ev.snippet or "agora" in ev.snippet or "turn" in ev.snippet for ev in finding.evidences)

    # ICE host & TURN credential 256 caps
    many = [f"turn:u{i}:p{i}@r{i}.cap.example.test:3478" for i in range(280)]
    cap_res = RtcScreenShareAnalyzer().analyze(FakeContext(dex_strings=many))
    assert cap_res.meta["rtc_screen_share"]["private_ice_relay_count"] == 256
    assert cap_res.meta["rtc_screen_share"]["turn_credential_count"] == 256
    assert len(cap_res.endpoints) == 256
    assert cap_res.meta.get("rtc_screen_share_budget_exhausted") is True

    # Linear time for repeated Agora calls in large input
    from fxapk.analyzers._rtc_helpers import has_local_ctx

    big = ("z" * 100_000) + "RtcEngine"
    t0 = time.perf_counter()
    for i in range(2000):
        has_local_ctx(big, i, i + 10, ("RtcEngine",), whole_cfg=True, ci=True)
    assert time.perf_counter() - t0 < 1.0


@pytest.mark.wallclock
def test_codex_rereview_agora_regex_and_ice_context_linear_scaling() -> None:
    import inspect

    from fxapk.analyzers._rtc_helpers import AGORA_CALL_RE, iter_ice_uris

    # Warm up regex and matcher before measuring
    assert AGORA_CALL_RE.search("RtcEngine.create(ctx, '0')") is None
    t0 = time.perf_counter()
    assert AGORA_CALL_RE.search("RtcEngine.create(" + (" " * 2000)) is None
    assert AGORA_CALL_RE.search("RtcEngine.create(" + (" " * 2000) + "ctx" + (" " * 2000)) is None
    assert time.perf_counter() - t0 < 0.5

    # iter_ice_uris streams incrementally as a generator (does not materialize a list)
    many_quoted = ' "turn:stream.example.test:3478"' * 2000
    gen = iter_ice_uris(many_quoted, "web", "assets/stream.js")
    assert inspect.isgenerator(gen)
    assert next(gen).group("host") == "stream.example.test"

    # Warmed-up relative scaling on both strict-prefiltered web JS and unprefiltered DEX paths
    assert list(iter_ice_uris("{turn:cfg.url}" * 100, "web", "assets/warm.js")) == []
    assert list(iter_ice_uris("{turn:cfg.url}" * 100, "dex", "dex_strings")) == []

    def _best_pair(small: str, large: str, kind: str, path: str, runs: int = 7) -> tuple[float, float]:
        best_small = best_large = float("inf")
        for _ in range(runs):
            s = time.perf_counter()
            list(iter_ice_uris(small, kind, path))
            m = time.perf_counter()
            list(iter_ice_uris(large, kind, path))
            e = time.perf_counter()
            best_small, best_large = min(best_small, m - s), min(best_large, e - m)
        return best_small, best_large

    web_small, web_large = "{turn:cfg.url}" * 9_000, "{turn:cfg.url}" * 36_000
    t_ws, t_wl = _best_pair(web_small, web_large, "web", "assets/big.js")
    assert t_wl < 2.0 and t_wl / max(t_ws, 1e-3) < 10

    dex_small, dex_large = "{turn:cfg.url}" * 4_000, "{turn:cfg.url}" * 36_000
    t_ds, t_dl = _best_pair(dex_small, dex_large, "dex", "dex_strings")
    assert t_dl < 2.0 and t_dl / max(t_ds, 1e-3) < 25

    res = RtcScreenShareAnalyzer().analyze(FakeContext(files={"assets/big.js": web_large.encode("ascii")}))
    assert res.endpoints == []


def test_codex_rereview_structured_resources_env_creds_and_multicast() -> None:
    xml_doc = b'<resources><string name="turn_url">turn:xml-turn.example.test:3478</string></resources>'
    yaml_doc = b"rtc:\n  urls: turn:yaml-turn.example.test:3478\n  items:\n    - turns:yaml-list.example.test:5349\n"
    ini_doc = b"[rtc]\nTURN_URL = turn:ini-turn.example.test:3478\n"
    env_doc = (
        b"TURN_URL = turn:env-turn.example.test:3478\n"
        b"TURN_USERNAME = env_user_1 # inline comment\n"
        b"TURN_PASSWORD = env_pass_2026\n"
    )
    env_interp = (
        b"TURN_URL=turn:env-interp.example.test:3478\n"
        b"TURN_USERNAME=${ENV_USER}\n"
        b"TURN_PASSWORD=env_pass_2026\n"
    )
    ctx = FakeContext(
        dex_strings=[
            "turn:mu:mp@224.0.0.251:3478",  # leak-scan: allow RFC 5771 mDNS multicast test fixture
            "turns:mu6:mp6@[ff02::1]:5349",  # leak-scan: allow RFC 4291 all-nodes IPv6 multicast test fixture
        ],
        files={
            "res/xml/rtc.xml": xml_doc,
            "assets/rtc.yaml": yaml_doc,
            "assets/rtc.ini": ini_doc,
            "assets/rtc.env": env_doc,
            "assets/interp.env": env_interp,
        },
    )
    res = RtcScreenShareAnalyzer().analyze(ctx)
    ep_map = {ep.value: ep for ep in res.endpoints}
    assert ep_map.get("xml-turn.example.test") is not None
    assert ep_map.get("yaml-turn.example.test") is not None
    assert ep_map.get("yaml-list.example.test") is not None
    assert ep_map.get("ini-turn.example.test") is not None
    assert ep_map.get("env-turn.example.test") is not None
    assert ep_map["224.0.0.251"].is_private is True  # leak-scan: allow RFC 5771 mDNS multicast test fixture
    assert ep_map["ff02::1"].is_private is True  # leak-scan: allow RFC 4291 all-nodes IPv6 multicast test fixture

    by_val = {ld.value: ld for ld in res.leads}
    assert by_val.get("webrtc_turn:env-turn.example.test=env_user_1:env_pass_2026") is not None
    assert by_val.get("webrtc_turn:env-interp.example.test=${ENV_USER}:env_pass_2026") is None
    assert by_val["webrtc_turn:224.0.0.251=mu:mp"].advice == "待核"  # leak-scan: allow RFC 5771 mDNS multicast test fixture
    assert by_val["webrtc_turn:ff02::1=mu6:mp6"].advice == "待核"


def test_codex_r3_turn_cap_no_misattribution_and_env_properties_creds() -> None:
    # 255 prior ICE hosts + backup (admitted 256th) + primary (dropped): must NOT attach creds to backup
    prior = [f"turn:p{i}.prior.example.test:3478" for i in range(255)]
    failover_env = (
        b"BACKUP_URL=turn:backup.example.test:3478\n"
        b"TURN_URL=turn:primary.example.test:3478\n"
        b"TURN_USERNAME=prod_user\n"
        b"TURN_PASSWORD=prod_pass\n"
    )
    cap_res = RtcScreenShareAnalyzer().analyze(FakeContext(dex_strings=prior, files={"assets/failover.env": failover_env}))
    cap_eps = {ep.value for ep in cap_res.endpoints}
    assert "backup.example.test" in cap_eps
    assert "primary.example.test" not in cap_eps
    assert cap_res.meta.get("rtc_screen_share_budget_exhausted") is True
    assert not any(ld.value.startswith("webrtc_turn:") for ld in cap_res.leads)

    # Unquoted shell/Windows env vars rejected; CRLF .env accepted; .properties keeps literal '#'
    ctx = FakeContext(
        files={
            "assets/shell.env": (
                b"TURN_URL=turn:sh.example.test:3478\n"
                b"export TURN_USERNAME=$USER\n"
                b"export TURN_PASSWORD=$PASSWORD\n"
            ),
            "assets/cmd.env": (
                b"TURN_URL=turn:cmd.example.test:3478\n"
                b"TURN_USERNAME=static_u\n"
                b"TURN_PASSWORD=$(cat /secret)\n"
            ),
            "assets/win.env": (
                b"TURN_URL=turn:win.example.test:3478\r\n"
                b"TURN_USERNAME=%TURN_USER%\r\n"
                b"TURN_PASSWORD=%TURN_PASS%\r\n"
            ),
            "assets/crlf.env": (
                b"TURN_URL=turn:crlf.example.test:3478\r\n"
                b"TURN_USERNAME=crlf_u\r\n"
                b"TURN_PASSWORD=crlf_p\r\n"
            ),
            "assets/rtc.properties": (
                b"TURN_URL=turn:prop.example.test:3478\r\n"
                b"TURN_USERNAME=prop_u\r\n"
                b"TURN_PASSWORD=abc#trailing\r\n"
            ),
        }
    )
    res = RtcScreenShareAnalyzer().analyze(ctx)
    turn_vals = {ld.value for ld in res.leads if ld.value.startswith("webrtc_turn:")}
    assert turn_vals == {
        "webrtc_turn:crlf.example.test=crlf_u:crlf_p",
        "webrtc_turn:prop.example.test=prop_u:abc#trailing",
    }


def test_codex_r4_colon_props_override_quoted_comment_and_txt_lines() -> None:
    # Colon-separated .properties URI recognized alongside '=' so backup host is NOT given creds
    mixed_props = (
        b"BACKUP_URL=turn:backup.example.test:3478\n"
        b"TURN_URL: turn:primary.example.test:3478\n"
        b"TURN_USERNAME=u_mix\n"
        b"TURN_PASSWORD=p_mix\n"
    )
    # Last-assignment-wins across unquoted & quoted overrides (including dynamic override clearing prior literal)
    override_props = (
        b"TURN_URL=turn:override.example.test:3478\n"
        b"TURN_USERNAME=u_ovr\n"
        b'TURN_PASSWORD="old_q"\n'
        b"TURN_PASSWORD=new_u\n"
    )
    override_quoted = (
        b"TURN_URL=turn:ovr-q.example.test:3478\n"
        b"TURN_USERNAME=u_ovrq\n"
        b"TURN_PASSWORD=old_u\n"
        b'TURN_PASSWORD="new_q" # trailing comment\n'
    )
    override_dyn = (
        b"TURN_URL=turn:ovr-dyn.example.test:3478\n"
        b"TURN_USERNAME=u_dyn\n"
        b"TURN_PASSWORD=old_lit\n"
        b"TURN_PASSWORD=$RUNTIME_SECRET\n"
    )
    # Quoted dotenv value with inline comment accepted; concatenated JS expression rejected
    quoted_env = (
        b"TURN_URL=turn:qenv.example.test:3478\n"
        b'TURN_USERNAME="quser" # inline\n'
        b'TURN_PASSWORD="qpass#1" # inline comment\r\n'
    )
    concat_env = (
        b"TURN_URL=turn:concat.example.test:3478\n"
        b'TURN_USERNAME="cuser"\n'
        b'TURN_PASSWORD="cpass" + suffix\n'
    )
    # Standalone ICE URI lines in small and large (>512B) .txt resources; JS object key still rejected
    small_txt = b"turn:relay1.example.test:3478\r\n  turns:relay2.example.test:5349  \n{turn:jskey.example.test}\n"
    large_txt = (b"# " + (b"x" * 600) + b"\n") + b"turn:bigrelay.example.test:3478\n"
    js_obj = b"const cfg = {\n  turn:jsfile.example.test\n};\n"
    res = RtcScreenShareAnalyzer().analyze(
        FakeContext(
            files={
                "assets/mixed.properties": mixed_props,
                "assets/override.properties": override_props,
                "assets/override.env": override_quoted,
                "assets/ovr_dyn.env": override_dyn,
                "assets/quoted.env": quoted_env,
                "assets/concat.env": concat_env,
                "assets/relays.txt": small_txt,
                "assets/big_relays.txt": large_txt,
                "assets/app.js": js_obj,
            }
        )
    )
    eps = {ep.value for ep in res.endpoints}
    assert {
        "backup.example.test",
        "primary.example.test",
        "relay1.example.test",
        "relay2.example.test",
        "bigrelay.example.test",
    } <= eps
    assert eps.isdisjoint({"jskey.example.test", "jsfile.example.test"})
    turn_vals = {ld.value for ld in res.leads if ld.value.startswith("webrtc_turn:")}
    assert turn_vals == {
        "webrtc_turn:override.example.test=u_ovr:new_u",
        "webrtc_turn:ovr-q.example.test=u_ovrq:new_q",
        "webrtc_turn:qenv.example.test=quser:qpass#1",
    }


def test_codex_r5_whitespace_props_extra_turn_guard_empty_override_and_yaml() -> None:
    # 1) Whitespace-separated .properties URI detected alongside '='; creds withheld (no backup misattribution)
    ws_props = (
        b"BACKUP_URL=turn:ws-backup.example.test:3478\n"
        b"TURN_URL turn:ws-primary.example.test:3478\n"
        b"TURN_USERNAME ws_user\n"
        b"TURN_PASSWORD ws_pass\n"
    )
    # Single whitespace-separated .properties host + whitespace creds accepted
    ws_single = (
        b"TURN_URL turn:ws-only.example.test:3478\n"
        b"TURN_USERNAME only_u\n"
        b"TURN_PASSWORD only_p#1\n"
    )
    # Fail-closed guard: unclassified second TURN URI blocks file-wide credential pairing on backup host
    unclass_conf = (
        b"BACKUP_URL=turn:guard-backup.example.test:3478\n"
        b"TURN_URL => turn:guard-extra.example.test:3478\n"
        b"TURN_USERNAME=gu\n"
        b"TURN_PASSWORD=gp\n"
    )
    # 3) Empty / null / dynamic / malformed overrides clear earlier literal values
    clear_empty = b"TURN_URL=turn:clr1.example.test\nTURN_USERNAME=u\nTURN_PASSWORD=alpha!\nTURN_PASSWORD=\n"
    clear_empty_q = b'TURN_URL=turn:clr2.example.test\nTURN_USERNAME=u\nTURN_PASSWORD=alpha!\nTURN_PASSWORD=""\n'
    clear_concat = b'TURN_URL=turn:clr3.example.test\nTURN_USERNAME=u\nTURN_PASSWORD=alpha!\nTURN_PASSWORD="a" + b\n'
    clear_prop_bare = b"TURN_URL=turn:clr4.example.test\nTURN_USERNAME=u\nTURN_PASSWORD=alpha!\nTURN_PASSWORD\n"
    clear_js = (
        b'const u = "turn:clr5.example.test";\n'
        b'const a = {urls: "turn:clr5.example.test", username: "old", password: "p", password: ""};\n'
    )
    # 4) YAML literal scalars preserved; null/tag/anchor/flow/block/empty clear prior literal
    yaml_ok = (
        b"rtc:\n"
        b"  turn_url: turn:yaml-ok.example.test:3478\n"
        b"  turn_username: validuser\n"
        b"  turn_password: password1#tag # inline comment\n"
    )
    yaml_cleared = (
        b"turn_url: turn:yaml-clr.example.test:3478\n"
        b"turn_username: u\n"
        b"turn_password: secret\n"
        b"turn_password: null\n"
    )
    yaml_tag = (
        b"turn_url: turn:yaml-tag.example.test:3478\n"
        b"turn_username: u\n"
        b"turn_password: secret\n"
        b"turn_password: !env TURN_PASS\n"
    )
    yaml_empty = (
        b"turn_url: turn:yaml-emp.example.test:3478\n"
        b"turn_username: u\n"
        b"turn_password: secret\n"
        b"turn_password:\n"
    )
    # JS comparison operator (===) must not clear prior literal assignment
    js_cmp = (
        b'const turn_url = "turn:jscmp.example.test:3478";\n'
        b'const turn_username = "ju";\n'
        b'const turn_password = "jp";\n'
        b'if (turn_password === "") {}\n'
    )
    res = RtcScreenShareAnalyzer().analyze(
        FakeContext(
            files={
                "assets/ws.properties": ws_props,
                "assets/ws_single.properties": ws_single,
                "assets/unclass.conf": unclass_conf,
                "assets/clr1.env": clear_empty,
                "assets/clr2.env": clear_empty_q,
                "assets/clr3.env": clear_concat,
                "assets/clr4.properties": clear_prop_bare,
                "assets/clr5.js": clear_js,
                "assets/ok.yaml": yaml_ok,
                "assets/clr.yml": yaml_cleared,
                "assets/tag.yaml": yaml_tag,
                "assets/emp.yaml": yaml_empty,
                "assets/cmp.js": js_cmp,
            }
        )
    )
    eps = {ep.value for ep in res.endpoints}
    assert {"ws-backup.example.test", "ws-primary.example.test", "ws-only.example.test", "yaml-ok.example.test"} <= eps
    turn_vals = {ld.value for ld in res.leads if ld.value.startswith("webrtc_turn:")}
    assert turn_vals == {
        "webrtc_turn:ws-only.example.test=only_u:only_p#1",
        "webrtc_turn:yaml-ok.example.test=validuser:password1#tag",
        "webrtc_turn:jscmp.example.test=ju:jp",
    }


def test_codex_r6_dex_explicit_ice_key_assignment_context() -> None:
    ctx = FakeContext(
        dex_strings=[
            "ICE_SERVERS=turn:dex-ice.example.test:3478",
            "app.coturn_host = turns:dex-coturn.example.test:5349\r\n",
            "header\nrtc.relay=stun:dex-relay.example.test:3478;extra",
            "{turn:js-brace.example.test}",
            "ICE_SERVERS: turn:colon-dex.example.test:3478",
            "FOO_BAR=turn:non-ice-key.example.test:3478",
        ],
        files={"assets/app.js": b"ICE_SERVERS=turn:js-file.example.test:3478\n"},
    )
    eps = {ep.value for ep in RtcScreenShareAnalyzer().analyze(ctx).endpoints}
    assert {"dex-ice.example.test", "dex-coturn.example.test", "dex-relay.example.test"} <= eps
    assert eps.isdisjoint(
        {"js-brace.example.test", "colon-dex.example.test", "non-ice-key.example.test", "js-file.example.test"}
    )


def test_codex_r7_dex_ice_key_component_boundaries() -> None:
    ctx = FakeContext(
        dex_strings=[
            "ICE_SERVERS=turn:a1.example.test:3478",
            "TURN_URL=turn:a2.example.test",
            "STUN_HOST=stun:a3.example.test",
            "COTURN_URI=turns:a4.example.test",
            "RELAY_SERVER=turn:a5.example.test",
            "rtc.turn.url=turn:a6.example.test",
            "iceServers=turn:a7.example.test",
            "turnUrl=turn:a8.example.test",
            "myTurnUrl=turn:a9.example.test",
            "TURNS_URL=turns:relay.example.test:5349",
            "STUNS_HOST=stuns:signals.example.test:5349",
            "WEBRTC_URL=stun:one.example.test:3478",
            "DEVICE=turn:r1.example.test",
            "SERVICE=turn:r2.example.test",
            "NOTICE=turn:r3.example.test",
            "RETURN_URL=turn:r4.example.test",
            "service=turn:r5.example.test",
            "returnUrl=turn:r6.example.test",
            "device_id=turn:r7.example.test",
            "practice_url=turn:r8.example.test",
            "const r = active ?\nservice=turn:settings.example.test;",
        ]
    )
    eps = {ep.value for ep in RtcScreenShareAnalyzer().analyze(ctx).endpoints}
    assert {
        *(f"a{i}.example.test" for i in range(1, 10)),
        "relay.example.test",
        "signals.example.test",
        "one.example.test",
    } <= eps
    assert eps.isdisjoint({*(f"r{i}.example.test" for i in range(1, 9)), "settings.example.test"})

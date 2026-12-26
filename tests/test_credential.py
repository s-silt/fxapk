"""第二波 RUNTIME_CREDENTIAL（运行时登录态/明文凭据采集）纯逻辑单测。

策略（与 test_cryptohook / test_merge 同范式）：全程无设备/无 Frida，只测可测纯函数——
- cryptohook.normalize_credential_event：规范化 + 高敏值截断/脱敏 + token 形态/熵闸过占位。
- cryptohook.FRIDA_OKHTTP_HOOK_JS：Frida JS 常量完整性（多 fallback 类名、send 通道）。
- merge.merge_runtime_credentials：合成 credential_events + shared_prefs xml → RUNTIME_CREDENTIAL
  Lead；OkHttp 明文 host 复用 _endpoints_from_plaintext 走 infra 分级并入端点。

真机部分（frida JS 注入 okhttp interceptor-before dump + adb pull shared_prefs）无法单测，
由用户在 MuMu 复验，与现有 cryptohook 真机 JS 行为一致。
"""

from __future__ import annotations

import json
from typing import Any

from fxapk.core.models import LeadCategory, Report
from fxapk.dynamic import cryptohook, merge


# ---------------------------------------------------------------------------
# 合成帮助器
# ---------------------------------------------------------------------------


def _make_report(
    *,
    endpoints: list[Any] | None = None,
    leads: list[Any] | None = None,
    meta: dict[str, Any] | None = None,
) -> Report:
    return Report(
        package_name="com.test.app",
        meta=dict(meta or {}),
        leads=list(leads or []),
        endpoints=list(endpoints or []),
        findings=[],
        analyzer_status=[],
    )


def _okhttp_payload(**kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "type": cryptohook.CREDENTIAL_MSG_TYPE,
        "source": "okhttp",
        "url": "https://api.fraud-c2.cn/login",
        "method": "POST",
    }
    base.update(kw)
    return base


def _send(payload: dict[str, Any]) -> dict[str, Any]:
    return {"type": "send", "payload": payload}


# ===========================================================================
# normalize_credential_event
# ===========================================================================


def test_normalize_credential_drops_non_dict_and_unknown_source() -> None:
    assert cryptohook.normalize_credential_event("x") is None
    assert cryptohook.normalize_credential_event({"source": "okhttp"}) is None  # 缺 url/key
    # 未知 source（既非 okhttp 也非 sharedprefs）→ None
    assert (
        cryptohook.normalize_credential_event(
            {"source": "memory", "url": "https://x.cn/a"}
        )
        is None
    )


def test_normalize_credential_okhttp_keeps_host_and_url() -> None:
    ev = cryptohook.normalize_credential_event(_okhttp_payload())
    assert ev is not None
    assert ev["source"] == "okhttp"
    assert ev["url"] == "https://api.fraud-c2.cn/login"
    assert ev["method"] == "POST"


def test_normalize_credential_truncates_authorization_token() -> None:
    """Authorization/Bearer token 是高敏个人信息：回传只留前后几位、中间打码（不留全文）。"""
    full = "Bearer " + "A" * 200
    ev = cryptohook.normalize_credential_event(
        _okhttp_payload(headers={"Authorization": full})
    )
    assert ev is not None
    auth = ev["headers"]["Authorization"]
    # 不留全文：长度远小于原始 200+ 字符
    assert len(auth) < 60
    # 保留方案前缀，凭据主体全掩码不留首尾
    assert auth == "Bearer [REDACTED]"


def test_normalize_credential_tls_decrypted_source_preserved_and_desensitized() -> None:
    """★P2：tls-decrypted 源（NSS keylog 解密还原的 HTTP 请求头）走 http 归一化——source 保留、高敏头整值脱敏。"""
    ev = cryptohook.normalize_credential_event(
        {
            "type": cryptohook.CREDENTIAL_MSG_TYPE,
            "source": "tls-decrypted",
            "url": "https://api.fraud-c2.cn/zj/api/user_login",
            "method": "POST",
            "headers": {"Authorization": "Bearer " + "S" * 120, "Cookie": "sid=" + "C" * 80},
        }
    )
    assert ev is not None
    assert ev["source"] == "tls-decrypted"  # 源保留（报告区分 Frida 明文 vs TLS 解密）
    assert ev["url"] == "https://api.fraud-c2.cn/zj/api/user_login"
    auth = ev["headers"]["Authorization"]
    assert auth == "Bearer [REDACTED]"  # 保留方案前缀，主体全掩码
    assert "S" * 120 not in auth  # ★token 全文不落
    assert ev["headers"]["Cookie"] == "[REDACTED]"  # Cookie 全掩码


def test_normalize_credential_url_query_token_desensitized() -> None:
    """★复审 MEDIUM：URL query 里的 token（access_token 等常挂 query）也脱敏、不落全文；host/path/参数名保留供抽端点。"""
    secret = "eyJhbGciOiJIUzI1NiJ9." + "A" * 120  # leak-scan: allow 合成 JWT 夹具，载荷是重复的 A（非真实凭据）；脱敏断言要求它形态上像 token
    ev = cryptohook.normalize_credential_event(
        {
            "type": cryptohook.CREDENTIAL_MSG_TYPE,
            "source": "tls-decrypted",
            "url": f"https://api.fraud-c2.cn/api/login?access_token={secret}&sid=abcd",
            "method": "GET",
            "headers": {"Cookie": "sid=x"},
        }
    )
    assert ev is not None
    assert secret not in ev["url"]  # ★token 全文不落
    assert ev["url"].startswith("https://api.fraud-c2.cn/api/login?access_token=")  # base+参数名保留
    assert ev["url"].endswith("access_token=[REDACTED]&sid=[REDACTED]")


def test_normalize_credential_masks_phone_number() -> None:
    """登录手机号是受害人高敏个人信息：中间打码。"""
    ev = cryptohook.normalize_credential_event(
        _okhttp_payload(body='{"mobile":"13800138000","pwd":"x"}')
    )
    assert ev is not None
    body = ev["body"]
    # 完整手机号不得出现在回传里（中间已打码）
    assert "13800138000" not in body
    assert "138" in body and "8000" in body  # 前后保留可比对


def test_normalize_credential_sharedprefs_token_passes_shape_gate() -> None:
    """真 token 形态（够长/多样）保留（截断后）；占位/空值过形态闸 → 占位标记。"""
    real = cryptohook.normalize_credential_event(
        {
            "type": cryptohook.CREDENTIAL_MSG_TYPE,
            "source": "sharedprefs",
            "name": "token",
            "value": "Abc123Xyz789Def456Ghi012Jkl345",
            "file": "user_prefs.xml",
        }
    )
    assert real is not None
    assert real["source"] == "sharedprefs"
    assert real["name"] == "token"
    # 真 token 形态保留（但截断，不留全文）
    assert real["value"]
    assert len(real["value"]) <= 40


def test_normalize_credential_placeholder_value_gated_out() -> None:
    """非凭据形态的值（占位/常量名 deviceToken 之类）→ 形态闸过滤为占位标记，不回传明文。"""
    ev = cryptohook.normalize_credential_event(
        {
            "type": cryptohook.CREDENTIAL_MSG_TYPE,
            "source": "sharedprefs",
            "name": "token",
            "value": "deviceToken",  # SDK 常量名，非真凭据
        }
    )
    assert ev is not None
    # 形态闸判非凭据 → value 被占位（不泄非凭据明文，且标明经过闸）
    assert ev["value"] != "deviceToken"


def test_normalize_credential_never_raises_on_garbage() -> None:
    assert cryptohook.normalize_credential_event(None) is None
    assert cryptohook.normalize_credential_event([]) is None
    # headers 类型错误也不抛
    ev = cryptohook.normalize_credential_event(_okhttp_payload(headers="notadict"))
    assert ev is not None  # url 仍在，headers 降级为空


# ===========================================================================
# make_typed_handler 路由（复用现有工厂）
# ===========================================================================


def test_credential_typed_handler_routes_and_never_raises() -> None:
    sink: list[dict[str, Any]] = []
    handler = cryptohook.make_typed_handler(
        sink, cryptohook.CREDENTIAL_MSG_TYPE, cryptohook.normalize_credential_event
    )
    handler(_send(_okhttp_payload()), None)
    # 别的通道（crypto）→ 忽略
    handler(_send({"type": cryptohook.CRYPTO_MSG_TYPE, "src": "cipher"}), None)
    handler("garbage", None)  # type: ignore[arg-type]
    handler({"type": "send", "payload": "notadict"}, None)
    assert len(sink) == 1
    assert sink[0]["source"] == "okhttp"


# ===========================================================================
# Frida OkHttp JS 常量完整性
# ===========================================================================


def test_frida_okhttp_hook_js_integrity() -> None:
    js = cryptohook.FRIDA_OKHTTP_HOOK_JS
    assert "Java.perform" in js
    # 多 fallback 类名（R8 混淆：随版本/混淆变化）
    assert "okhttp3.RealCall" in js
    assert "RealInterceptorChain" in js
    assert "send(" in js  # 回传通道
    assert cryptohook.CREDENTIAL_MSG_TYPE in js  # 通道判别值与 Python 一致


# ===========================================================================
# merge.merge_runtime_credentials
# ===========================================================================


def _write_runtime_report(
    tmp_path: Any,
    *,
    credential_events: list[dict[str, Any]] | None = None,
) -> str:
    import json

    payload = {
        "package_name": "com.test.app",
        "credential_events": list(credential_events or []),
    }
    path = tmp_path / "runtime_report.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return str(path)


def test_merge_credentials_produces_runtime_credential_lead(tmp_path: Any) -> None:
    rr = _write_runtime_report(
        tmp_path,
        credential_events=[
            {
                "source": "okhttp",
                "url": "https://api.fraud-c2.cn/login",
                "method": "POST",
                "headers": {"Authorization": "Bearer A…ZZZ"},
                "body": '{"mobile":"138****8000"}',
            }
        ],
    )
    report = _make_report()
    stats = merge.merge_runtime_credentials(report, rr)

    cred_leads = [
        lead for lead in report.leads if lead.category == LeadCategory.RUNTIME_CREDENTIAL
    ]
    assert len(cred_leads) >= 1
    assert stats["credential_leads"] >= 1
    lead = cred_leads[0]
    # 合规提示：含高敏个人信息处置
    assert "高敏" in lead.notes or "合规" in lead.notes
    # where_to_request：凭 token/手机号向平台/运营商调证
    assert lead.where_to_request


def test_merge_credentials_okhttp_host_merged_as_endpoint_via_infra(tmp_path: Any) -> None:
    """OkHttp 明文真实 host 复用 _endpoints_from_plaintext 并入端点，走 infra 分级。"""
    rr = _write_runtime_report(
        tmp_path,
        credential_events=[
            {"source": "okhttp", "url": "https://c2.fraud-gw.cn/api/login", "method": "POST"}
        ],
    )
    report = _make_report()
    merge.merge_runtime_credentials(report, rr)

    # host 作为 domain 端点并入
    values = {ep.value for ep in report.endpoints}
    assert "c2.fraud-gw.cn" in values
    # 走 infra 分级：疑似 App 自有服务 → 建议调证（DOMAIN lead）
    from fxapk.core import infra

    domain_leads = [
        lead for lead in report.leads if lead.category == LeadCategory.DOMAIN
    ]
    assert any(
        lead.value == "c2.fraud-gw.cn" and lead.advice == infra.ADVICE_INVESTIGATE
        for lead in domain_leads
    )


def test_merge_credentials_tls_decrypted_lead_and_host_endpoint(tmp_path: Any) -> None:
    """★P2：tls-decrypted 凭据（NSS keylog 解密还原）与 okhttp 同等待遇——产 RUNTIME_CREDENTIAL 线索
    + host 复用 _endpoints_from_plaintext 并入端点走 infra 分级（修 merge 只认 okhttp 的下游漏洞）。"""
    rr = _write_runtime_report(
        tmp_path,
        credential_events=[
            {
                "source": "tls-decrypted",
                "url": "https://c2.fraud-gw.cn/zj/api/user_login",
                "method": "POST",
                "headers": {"Authorization": "Bearer A…ZZZ"},
            }
        ],
    )
    report = _make_report()
    stats = merge.merge_runtime_credentials(report, rr)
    cred_leads = [lead for lead in report.leads if lead.category == LeadCategory.RUNTIME_CREDENTIAL]
    assert len(cred_leads) >= 1 and stats["credential_leads"] >= 1
    assert any("TLS解密登录态" in lead.value for lead in cred_leads)  # 来源标签区分 okhttp vs 解密
    assert "c2.fraud-gw.cn" in {ep.value for ep in report.endpoints}  # host 并入端点（下游漏洞已修）


def test_merge_credentials_known_infra_host_marked_skip(tmp_path: Any) -> None:
    """OkHttp 明文 host 命中 KNOWN_INFRA（CDN）→ 无需调证，绝不把 CDN 当 C2。"""
    rr = _write_runtime_report(
        tmp_path,
        credential_events=[
            {"source": "okhttp", "url": "https://res.myqcloud.com/a", "method": "GET"}
        ],
    )
    report = _make_report()
    merge.merge_runtime_credentials(report, rr)

    from fxapk.core import infra

    lead = next(
        (lead for lead in report.leads if lead.value == "res.myqcloud.com"), None
    )
    assert lead is not None
    assert lead.advice == infra.ADVICE_SKIP


def test_merge_credentials_sharedprefs_token_lead(tmp_path: Any) -> None:
    rr = _write_runtime_report(
        tmp_path,
        credential_events=[
            {
                "source": "sharedprefs",
                "name": "token",
                "value": "Abc1…f456",
                "file": "user_prefs.xml",
            }
        ],
    )
    report = _make_report()
    stats = merge.merge_runtime_credentials(report, rr)
    assert stats["credential_leads"] >= 1
    cred_leads = [
        lead for lead in report.leads if lead.category == LeadCategory.RUNTIME_CREDENTIAL
    ]
    assert any("token" in lead.value for lead in cred_leads)


def test_merge_credentials_empty_when_no_events(tmp_path: Any) -> None:
    rr = _write_runtime_report(tmp_path, credential_events=[])
    report = _make_report()
    stats = merge.merge_runtime_credentials(report, rr)
    assert stats["credential_leads"] == 0
    assert not [
        lead for lead in report.leads if lead.category == LeadCategory.RUNTIME_CREDENTIAL
    ]


def test_merge_credentials_never_raises_on_missing_file() -> None:
    report = _make_report()
    stats = merge.merge_runtime_credentials(report, "nonexistent_runtime_report.json")
    assert stats["credential_leads"] == 0


def test_merge_credentials_dedups_repeated_events(tmp_path: Any) -> None:
    """同一 (source, key) 凭据多次出现 → 去重为一条 Lead。"""
    rr = _write_runtime_report(
        tmp_path,
        credential_events=[
            {"source": "sharedprefs", "name": "token", "value": "Abc1…f456", "file": "p.xml"},
            {"source": "sharedprefs", "name": "token", "value": "Abc1…f456", "file": "p.xml"},
        ],
    )
    report = _make_report()
    merge.merge_runtime_credentials(report, rr)
    cred_leads = [
        lead for lead in report.leads if lead.category == LeadCategory.RUNTIME_CREDENTIAL
    ]
    token_leads = [lead for lead in cred_leads if "token" in lead.value]
    assert len(token_leads) == 1


# ===========================================================================
# extract_sharedprefs_credentials（从 shared_prefs xml 正则抠凭据）
# ===========================================================================

_PREFS_XML = """<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <string name="token">Abc123Xyz789Def456Ghi012Jkl345</string>
    <string name="merchant_no">M88888888</string>
    <string name="invite_code">FX2024</string>
    <string name="mobile">13800138000</string>
    <int name="login_status" value="1" />
    <string name="nickname">张三</string>
</map>
"""


def test_extract_sharedprefs_credentials_picks_sensitive_keys() -> None:
    creds = cryptohook.extract_sharedprefs_credentials(_PREFS_XML, "user_prefs.xml")
    keys = {c["name"] for c in creds}
    # 命中敏感键：token / 商户号 / 邀请码 / 手机号 / 登录态
    assert "token" in keys
    assert "merchant_no" in keys
    assert "invite_code" in keys
    # 普通键（nickname）不抠
    assert "nickname" not in keys


def test_extract_sharedprefs_credentials_truncates_token() -> None:
    creds = cryptohook.extract_sharedprefs_credentials(_PREFS_XML, "user_prefs.xml")
    token = next(c for c in creds if c["name"] == "token")
    # 真 token 截断：不留全文
    assert len(token["value"]) < len("Abc123Xyz789Def456Ghi012Jkl345")


def test_extract_sharedprefs_credentials_never_raises_on_bad_xml() -> None:
    assert cryptohook.extract_sharedprefs_credentials("<not valid xml", "x.xml") == []
    assert cryptohook.extract_sharedprefs_credentials("", "x.xml") == []


def test_b1_4_cryptohook_preserves_attribution_allowlist_and_masks_auth_otp_jwt_url_parts() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig_part_xyz123"  # leak-scan: allow 合成 JWT 夹具，非真实凭据
    ev = cryptohook.normalize_credential_event(
        _okhttp_payload(
            url=(
                "https://tester:Pass999@api.example.test/v1/pay;jsessionid=JSESS999"
                "?mch_id=MCH20260001&appid=wx1234567890&AccessKeyId=LTAI_SYNTH_ANCHOR"
                "&X-Amz-Credential=AKIA_SYNTH%2F2026&invite_code=INV888&channel=ch01&agent_id=ag77"
                f"&code=654321&x=1234&password=SecretPW&tok={jwt}#fragSecret"
            ),
            headers={
                "X-Amz-Credential": "AKIA_SYNTH/2026",
                "mch_id": "MCH20260001",
                "Authorization": f"Bearer {jwt}",
                "Set-Cookie": "sid=abc; HttpOnly",
                "X-Custom": f"hdr {jwt}",
            },
            body=(
                f'{{"mch_id":"MCH20260001","sub_mch_id":"SUB99","partner_id":"P1",'
                f'"appkey":"AK99","ossaccesskeyid":"OSS99","pwd":"pw123",'
                f'"otp":"482910","k":778899,"jwt_note":"{jwt}","mobile":"13800138000"}}'
            ),
        )
    )
    assert ev is not None
    assert "tester" not in ev["url"] and "Pass999" not in ev["url"]
    assert "JSESS999" not in ev["url"] and "fragSecret" not in ev["url"]
    assert "mch_id=MCH20260001" in ev["url"]
    assert "appid=wx1234567890" in ev["url"]
    assert "AccessKeyId=LTAI_SYNTH_ANCHOR" in ev["url"]
    assert "invite_code=INV888" in ev["url"]
    assert "channel=ch01" in ev["url"] and "agent_id=ag77" in ev["url"]
    assert "code=[REDACTED]" in ev["url"] and "x=[REDACTED]" in ev["url"]
    assert "password=[REDACTED]" in ev["url"] and jwt not in ev["url"]
    assert ev["headers"]["X-Amz-Credential"] == "AKIA_SYNTH/2026"
    assert ev["headers"]["mch_id"] == "MCH20260001"
    assert ev["headers"]["Authorization"] == "Bearer [REDACTED]"
    assert ev["headers"]["Set-Cookie"] == "[REDACTED]"
    assert jwt not in ev["headers"]["X-Custom"]
    assert "MCH20260001" in ev["body"] and "SUB99" in ev["body"]
    assert "pw123" not in ev["body"] and "482910" not in ev["body"] and "778899" not in ev["body"]
    assert jwt not in ev["body"] and "138****8000" in ev["body"]

    creds = cryptohook.extract_sharedprefs_credentials(_PREFS_XML, "user_prefs.xml")
    by_name = {c["name"]: c["value"] for c in creds}
    assert by_name["merchant_no"] == "M88888888"
    assert by_name["invite_code"] == "FX2024"
    assert by_name["token"] == "[REDACTED]"

    # Allowlisted container recurses; truncated JSON masks whole body; short JWT & bare query masked.
    long_anchor = "A" * 600
    short_jwt = "eyJ9.eyJ9.s"
    nested = cryptohook.normalize_credential_event(
        _okhttp_payload(
            url=f"https://api.example.test/v1/x?{short_jwt}&mch_id={long_anchor}",
            headers={"mch_id": long_anchor},
            body='{"mch_id":{"pwd":"NestedSecret","otp":"123456","channel":"ch9"}}',
        )
    )
    assert nested is not None
    assert short_jwt not in nested["url"]
    assert nested["headers"]["mch_id"] == long_anchor
    assert "NestedSecret" not in nested["body"] and "123456" not in nested["body"] and "ch9" in nested["body"]

    trunc = cryptohook.normalize_credential_event(_okhttp_payload(body='{"pwd":"TruncSecret'))
    assert trunc is not None and trunc["body"] == "[REDACTED]"

    sp_otp = cryptohook.normalize_credential_event(
        {"source": "sharedprefs", "name": "login_token", "value": "1234", "file": "p.xml"}
    )
    assert sp_otp is not None and sp_otp["value"] == "[REDACTED]"
    sp_long = cryptohook.normalize_credential_event(
        {"source": "sharedprefs", "name": "x-amz-credential", "value": long_anchor, "file": "p.xml"}
    )
    assert sp_long is not None and sp_long["value"] == long_anchor

    # Non-ey second JWT segment (.ewo), JWT in key, malformed URL userinfo, Referer/JSON URL, multiline form, numeric mobile.
    ewo_jwt = "eyJ9.ewo1.s"
    edge = cryptohook.normalize_credential_event(
        _okhttp_payload(
            url="https://baduser:BadPass@[invalid/p?x=1#f",
            headers={
                "Referer": "https://ref.example.test/p?code=998877",
                "mch_id": ewo_jwt,
                ewo_jwt: "v",
            },
            body=f'{{"{ewo_jwt}":"1","mobile":13800138000,"next":"https://n.example.test/a?code=112233"}}',
        )
    )
    assert edge is not None
    assert "BadPass" not in edge["url"] and "baduser" not in edge["url"]
    assert "998877" not in edge["headers"]["Referer"]
    assert ewo_jwt not in edge["headers"]["mch_id"]
    assert all(ewo_jwt not in k for k in edge["headers"])
    assert ewo_jwt not in edge["body"] and "13800138000" not in edge["body"] and "138****8000" in edge["body"]
    assert "112233" not in edge["body"]
    ml = cryptohook.normalize_credential_event(_okhttp_payload(body="a=1&\ncode=556677"))
    assert ml is not None and ml["body"] == "[REDACTED]"

    # Deeply nested URL (~4.5 KB) must stay bounded without RecursionError and strip inner query/userinfo.
    deep_url = "ws://a.example.test?a=" * 220 + "https://u:SecretDeep@b.example.test/p?token=DeepTok999999"
    assert len(deep_url) > 4000
    deep_ev = cryptohook.normalize_credential_event(
        _okhttp_payload(
            url=deep_url,
            headers={"Referer": deep_url},
            body=f'{{"ref":"{deep_url}"}}',
        )
    )
    assert deep_ev is not None
    for secret in ("SecretDeep", "DeepTok999999"):
        assert secret not in deep_ev["url"]
        assert secret not in deep_ev["headers"]["Referer"]
        assert secret not in deep_ev["body"]

    # Allowlisted key carrying an embedded URL still gets URL-scrubbed (userinfo & auth query stripped).
    chan_ev = cryptohook.normalize_credential_event(
        _okhttp_payload(
            url="https://api.example.test/v1/x?channel=https%3A%2F%2Fu%3AChanPass%40h.example.test%2F%3Ftoken%3DChanSecret99",
            headers={"channel": "https://u:ChanPass@h.example.test/?token=ChanSecret99"},
            body='{"channel":"https://u:ChanPass@h.example.test/?token=ChanSecret99"}',
        )
    )
    assert chan_ev is not None
    for secret in ("ChanPass", "ChanSecret99"):
        assert secret not in chan_ev["url"]
        assert secret not in chan_ev["headers"]["channel"]
        assert secret not in chan_ev["body"]


def test_normalize_credential_keeps_ordinary_numeric_config_fields() -> None:
    """A17 回归：普通配置键的纯数字值（端口/超时）不是 OTP，不得被误抹成 [REDACTED]。

    仅 4–8 位纯数字不足以构成一次性验证码；明确的 OTP/校验码键与未知短键仍须掩码。
    """
    ev = cryptohook.normalize_credential_event(
        _okhttp_payload(
            body=(
                "apiPort=8443&timeout=3000&label=Library&otp=654321&x=123456&report=123456"
                "&otp_port=654321&pin_timeout=1234&x_port=123456&connect_timeout=5000"
            ),
            headers={"apiPort": "8443", "timeout": "3000"},
        )
    )
    assert ev is not None
    # 反例：带 _port/_timeout 后缀的 OTP 键与未知短键不得借"普通配置"豁免逃过掩码。
    assert (
        ev["body"]
        == "apiPort=8443&timeout=3000&label=Library&otp=[REDACTED]&x=[REDACTED]&report=[REDACTED]"
        "&otp_port=[REDACTED]&pin_timeout=[REDACTED]&x_port=[REDACTED]&connect_timeout=5000"
    )
    assert ev["headers"]["apiPort"] == "8443"
    assert ev["headers"]["timeout"] == "3000"

    # JSON 数字与字符串两种形态同样保留普通配置键，OTP 键仍掩码。
    json_ev = cryptohook.normalize_credential_event(
        _okhttp_payload(
            body='{"apiPort":8443,"timeout":3000,"apiTimeout":"5000","smsCode":"1234"}',
        )
    )
    assert json_ev is not None
    parsed = json.loads(json_ev["body"])
    assert parsed["apiPort"] == 8443
    assert parsed["timeout"] == 3000
    assert parsed["apiTimeout"] == "5000"
    assert parsed["smsCode"] == "[REDACTED]"

    # URL query 形态同样不误抹端口/超时配置。
    url_ev = cryptohook.normalize_credential_event(
        _okhttp_payload(url="https://api.example.test/v1/config?apiPort=8443&timeout=3000")
    )
    assert url_ev is not None
    assert url_ev["url"].endswith("apiPort=8443&timeout=3000")


def test_embedded_url_attribution_anchor_is_not_phone_masked() -> None:
    """内嵌 URL 查询串里的白名单归属键（含百分号编码的键名、带斜杠的取值）保留原值；URL 之外、URL 路径、参数名与紧跟在取值后面的手机号照常打码。"""
    anchor = "13800138000"
    header = cryptohook._desensitize_header(
        "X-Note", f"go https://pay.example.test/cb?mch_id={anchor}&mobile={anchor}&x=1 now, call {anchor}"
    )
    assert header == (
        f"go https://pay.example.test/cb?mch_id={anchor}&mobile=[REDACTED]&x=1 now, call 138****8000"
    )

    body = json.loads(cryptohook._desensitize_body(json.dumps({
        "notify_url": f"https://pay.example.test/cb?mch_id={anchor}&mobile={anchor}",
        "phone": anchor,
    })))
    assert body == {
        "notify_url": f"https://pay.example.test/cb?mch_id={anchor}&mobile=[REDACTED]",
        "phone": "138****8000",
    }

    form = cryptohook._desensitize_body(
        f"mch_id={anchor}&mobile={anchor}"
        f"&return_url=https%3A%2F%2Fpay.example.test%2Fcb%3Fmch_id%3D{anchor}%26tel%3D{anchor}"
    )
    assert form == (
        f"mch_id={anchor}&mobile=138****8000"
        f"&return_url=https://pay.example.test/cb?mch_id={anchor}&tel=[REDACTED]"
    )

    path_text = cryptohook._desensitize_header(
        "X-Note", f"see https://pay.example.test/u/{anchor}/p?agent_id={anchor}"
    )
    assert path_text == f"see https://pay.example.test/u/138****8000/p?agent_id={anchor}"

    other = "13900139000"
    key_text = cryptohook._desensitize_header(
        "X-Note", f"go https://pay.example.test/cb?mch_id={anchor}&{other}=1 x"
    )
    assert key_text == f"go https://pay.example.test/cb?mch_id={anchor}&139****9000=1 x"

    glued_text = cryptohook._desensitize_header(
        "X-Note", f"[链接](https://pay.example.test/?mch_id={anchor})，电话{other}"
    )
    assert glued_text == f"[链接](https://pay.example.test/?mch_id={anchor})，电话139****9000"

    encoded_key_text = cryptohook._desensitize_header(
        "X-Note", f"enc https://pay.example.test/cb?mch%5Fid={anchor}&x={other}"
    )
    assert encoded_key_text == f"enc https://pay.example.test/cb?mch%5Fid={anchor}&x=[REDACTED]"

    slash_value_text = cryptohook._desensitize_header(
        "X-Note", f"via https://pay.example.test/cb?channel=store/{anchor}&x=1"
    )
    assert slash_value_text == f"via https://pay.example.test/cb?channel=store/{anchor}&x=1"

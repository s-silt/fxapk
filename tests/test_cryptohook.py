"""fxapk.dynamic.cryptohook 的单测（P0 运行时密钥 hook 纯逻辑层）。

策略：全程无设备/无 Frida，只测 on_message handler 规范化、活体配方反推、冒充品牌抽取、
transformation 拆分、Frida JS 常量完整性。Frida JS 本身的真机行为由用户在 MuMu 复验。
"""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from fxapk.dynamic import cryptohook

# 合成 key（32 个 ASCII 字符，按 UTF-8 当 key —— CryptoJS enc.Utf8.parse 口径）。
_KEY = "0123456789abcdef0123456789abcdef"
_KEY_HEX = _KEY.encode("utf-8").hex()  # JS 侧 getEncoded() 回传的 key bytes 的 hex


def _send(payload: dict[str, Any]) -> dict[str, Any]:
    """包成 Frida send 消息。"""
    return {"type": "send", "payload": {"type": cryptohook.CRYPTO_MSG_TYPE, **payload}}


def _cipher_init(**kw: Any) -> dict[str, Any]:
    base = {"src": "cipher", "event": "init", "transformation": "AES/CFB/PKCS5Padding"}
    base.update(kw)
    return base


# ---------------------------------------------------------------------------
# make_message_handler
# ---------------------------------------------------------------------------


def test_make_message_handler_collects_send_payload() -> None:
    sink: list[dict[str, Any]] = []
    handler = cryptohook.make_message_handler(sink)
    handler(_send(_cipher_init(key_hex=_KEY_HEX, iv_hex="61626364616263646162636461626364")), None)
    assert len(sink) == 1
    ev = sink[0]
    assert ev["src"] == "cipher"
    assert ev["event"] == "init"
    assert ev["key_hex"] == _KEY_HEX
    assert ev["transformation"] == "AES/CFB/PKCS5Padding"


def test_handler_ignores_non_apkscan_and_error_messages() -> None:
    sink: list[dict[str, Any]] = []
    handler = cryptohook.make_message_handler(sink)
    # 非本通道 send
    handler({"type": "send", "payload": {"type": "other", "src": "x"}}, None)
    # error 消息（JS 异常）：记 warning、不入 sink、不抛
    handler({"type": "error", "description": "boom", "stack": "..."}, None)
    # payload 非 dict
    handler({"type": "send", "payload": "notadict"}, None)
    # message 非 dict
    handler("garbage", None)  # type: ignore[arg-type]
    handler(None, None)
    assert sink == []


def test_handler_never_raises_on_garbage_payload() -> None:
    sink: list[dict[str, Any]] = []
    handler = cryptohook.make_message_handler(sink)
    # payload 缺 src/event → normalize 返回 None，不入 sink、不抛
    handler(_send({"foo": "bar"}), None)
    assert sink == []


def test_handler_logs_warning_on_error_message(caplog) -> None:
    """error 消息（JS 异常）必须记 warning（JS 异常诊断的唯一出口），不入 sink、不抛。"""
    import logging

    sink: list[dict[str, Any]] = []
    handler = cryptohook.make_message_handler(sink)
    with caplog.at_level(logging.WARNING):
        handler({"type": "error", "description": "TypeError: x", "stack": "..."}, None)
    assert sink == []
    assert any("Frida JS 异常" in r.message for r in caplog.records)


def test_handler_swallows_exception_in_body(monkeypatch, caplog) -> None:
    """不变量 #8 最后防线：handler 内部抛异常被吞住（绝不炸 Frida 会话），记 exception。"""
    import logging

    def _boom(payload: Any) -> dict[str, Any]:
        raise RuntimeError("normalize boom")

    monkeypatch.setattr(cryptohook, "normalize_crypto_event", _boom)
    sink: list[dict[str, Any]] = []
    handler = cryptohook.make_message_handler(sink)
    with caplog.at_level(logging.ERROR):
        handler(_send(_cipher_init(key_hex=_KEY_HEX)), None)  # 不抛即通过
    assert sink == []
    assert any("处理 Frida 消息异常" in r.message for r in caplog.records)


def test_handler_respects_sink_cap(monkeypatch) -> None:
    monkeypatch.setattr(cryptohook, "_SINK_CAP", 2)
    sink: list[dict[str, Any]] = []
    handler = cryptohook.make_message_handler(sink)
    for i in range(4):
        handler(_send(_cipher_init(src=f"cipher{i}", key_hex=_KEY_HEX)), None)
    # 2 条真事件 + 1 条 _capped 占位（触发一次性 warning 后停）
    real = [e for e in sink if not e.get("_capped")]
    capped = [e for e in sink if e.get("_capped")]
    assert len(real) == 2
    assert len(capped) == 1


# ---------------------------------------------------------------------------
# normalize_crypto_event
# ---------------------------------------------------------------------------


def test_normalize_drops_non_dict_and_missing_fields() -> None:
    assert cryptohook.normalize_crypto_event("x") is None
    assert cryptohook.normalize_crypto_event({"src": "cipher"}) is None  # 缺 event
    assert cryptohook.normalize_crypto_event({"event": "init"}) is None  # 缺 src


def test_normalize_rejects_bad_hex_key() -> None:
    ev = cryptohook.normalize_crypto_event(
        {"src": "cipher", "event": "init", "key_hex": "ZZZZ", "iv_hex": "not-hex"}
    )
    assert ev is not None
    assert ev["key_hex"] is None  # 非合法 hex → None
    assert ev["iv_hex"] is None


# ---------------------------------------------------------------------------
# recipe_from_events
# ---------------------------------------------------------------------------


def test_recipe_from_events_prefers_utf8_key_when_ascii() -> None:
    events = [_cipher_init(key_hex=_KEY_HEX)]
    recipe = cryptohook.recipe_from_events(events)
    assert recipe is not None
    assert recipe["key"] == _KEY  # 可见 ASCII → 还原成 utf8 串
    assert recipe["key_encoding"] == "utf8"
    assert recipe["algo"] == "AES"
    assert recipe["mode"] == "CFB"
    assert recipe["padding"] == "Pkcs7"


def test_recipe_from_events_hex_key_when_binary() -> None:
    bin_key_hex = "00112233445566778899aabbccddeeff"  # 含不可见字节
    events = [_cipher_init(key_hex=bin_key_hex)]
    recipe = cryptohook.recipe_from_events(events)
    assert recipe is not None
    assert recipe["key"] == bin_key_hex
    assert recipe["key_encoding"] == "hex"


def test_recipe_from_events_constant_iv_sets_fixed() -> None:
    iv_ascii = "abcdefghijklmnop"  # 16 可见 ASCII
    iv_hex = iv_ascii.encode("utf-8").hex()
    events = [
        _cipher_init(key_hex=_KEY_HEX, iv_hex=iv_hex),
        _cipher_init(key_hex=_KEY_HEX, iv_hex=iv_hex),  # 恒定
    ]
    recipe = cryptohook.recipe_from_events(events)
    assert recipe is not None
    assert recipe["iv_derive"] == "fixed"
    # key_encoding=utf8 且 iv 可见 ASCII → iv_value 用 ascii 串
    assert recipe["iv_value"] == iv_ascii


def test_recipe_from_events_varying_iv_not_fixed() -> None:
    """风险缓解：iv 每请求变（md5(key+ts)）时绝不设 fixed，仅反哺 key、iv 交静态推导。"""
    events = [
        _cipher_init(key_hex=_KEY_HEX, iv_hex="61626364616263646162636461626364"),
        _cipher_init(key_hex=_KEY_HEX, iv_hex="71727374717273747172737471727374"),  # 变化
    ]
    recipe = cryptohook.recipe_from_events(events)
    assert recipe is not None
    assert "iv_derive" not in recipe  # 不设 fixed
    assert "iv_value" not in recipe
    assert recipe["key"] == _KEY  # key 仍反哺


def test_recipe_from_events_none_when_no_key() -> None:
    events = [{"src": "cipher", "event": "doFinal", "plaintext_b64": "eyJhIjoxfQ=="}]
    assert cryptohook.recipe_from_events(events) is None
    assert cryptohook.recipe_from_events([]) is None


def test_recipe_from_events_dominant_key_wins() -> None:
    other = "aa" * 16
    events = [
        _cipher_init(key_hex=_KEY_HEX),
        _cipher_init(key_hex=_KEY_HEX),
        _cipher_init(key_hex=other),
    ]
    recipe = cryptohook.recipe_from_events(events)
    assert recipe is not None
    assert recipe["key"] == _KEY  # 出现 2 次 > 1 次


def test_recipe_from_events_mac_key_only_as_fallback() -> None:
    """Mac(HMAC) key 仅在无 cipher/secretkeyspec key 时兜底。"""
    mac_hex = "aabbccddeeff00112233445566778899"
    events = [{"src": "mac", "event": "init", "key_hex": mac_hex}]
    recipe = cryptohook.recipe_from_events(events)
    assert recipe is not None
    assert recipe["key_encoding"] == "hex"
    assert recipe["key"] == mac_hex


# ---------------------------------------------------------------------------
# transformation_parts
# ---------------------------------------------------------------------------


def test_transformation_parts_full() -> None:
    assert cryptohook.transformation_parts("AES/CFB/PKCS5Padding") == ("AES", "CFB", "Pkcs7")
    assert cryptohook.transformation_parts("AES/CBC/NoPadding") == ("AES", "CBC", "NoPadding")
    assert cryptohook.transformation_parts("DESede/ECB/PKCS7Padding") == ("3DES", "ECB", "Pkcs7")


def test_transformation_parts_algo_only() -> None:
    assert cryptohook.transformation_parts("AES") == ("AES", "", "")
    assert cryptohook.transformation_parts("") == ("", "", "")


def test_transformation_parts_preserves_cfb_segment() -> None:
    """★CFB8 段位不得被折叠成 CFB——两者密文不同，折叠后 appcrypto 按 128 解会得乱码。"""
    assert cryptohook.transformation_parts("AES/CFB8/NoPadding") == ("AES", "CFB8", "NoPadding")
    assert cryptohook.transformation_parts("AES/CFB128/PKCS5Padding") == ("AES", "CFB128", "Pkcs7")
    # 无段位后缀的 CFB 保持不变（默认整块反馈）。
    assert cryptohook.transformation_parts("AES/CFB/PKCS5Padding") == ("AES", "CFB", "Pkcs7")
    # 其余模式不受影响（段位语义只属 CFB）。
    assert cryptohook._norm_mode("CBC") == "CBC"


# ---------------------------------------------------------------------------
# brand_hints_from_events
# ---------------------------------------------------------------------------


def _doFinal_plain(obj: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    return {
        "src": "cipher",
        "event": "doFinal",
        "opmode": 2,
        "plaintext_b64": base64.b64encode(raw).decode("ascii"),
    }


def test_brand_hints_from_events_extracts_webname() -> None:
    events = [_doFinal_plain({"webName": "示例证券", "register": "/api/register"})]
    hints = cryptohook.brand_hints_from_events(events)
    assert "示例证券" in hints


def test_brand_hints_from_events_catches_industry_token() -> None:
    events = [_doFinal_plain({"foo": "华西银行股份有限公司", "x": 1})]
    hints = cryptohook.brand_hints_from_events(events)
    assert any("银行" in h for h in hints)


def test_brand_hints_from_events_empty_when_no_plaintext() -> None:
    assert cryptohook.brand_hints_from_events([_cipher_init(key_hex=_KEY_HEX)]) == []
    assert cryptohook.brand_hints_from_events([]) == []


# ---------------------------------------------------------------------------
# Frida JS 常量完整性
# ---------------------------------------------------------------------------


def test_frida_crypto_hook_js_integrity() -> None:
    js = cryptohook.FRIDA_CRYPTO_HOOK_JS
    assert "Java.perform" in js
    assert "javax.crypto.Cipher" in js
    assert "doFinal" in js
    assert "SecretKeySpec" in js
    assert "IvParameterSpec" in js
    assert "CryptoJS" in js  # WebView 补充路径
    assert "send(" in js  # 回传通道
    assert "apkscan-crypto" in js  # 通道判别值与 Python 端一致


# ---------------------------------------------------------------------------
# 内嵌 Frida JS 外置为 frida_js/*.js（importlib.resources 读取）：逐字一致 + 装后可读
# ---------------------------------------------------------------------------

# 8 个对外常量 ↔ frida_js/ 下 .js 资源文件（capture.py 拼接注入真机的全部脚本）。
_FRIDA_JS_FILES: dict[str, str] = {
    "FRIDA_CRYPTO_HOOK_JS": "crypto_hook.js",
    "FRIDA_JSBRIDGE_HOOK_JS": "jsbridge_hook.js",
    "FRIDA_SENSITIVE_API_HOOK_JS": "sensitive_api_hook.js",
    "FRIDA_ANTIDETECT_JS": "sample_runtime_compat.js",
    "FRIDA_OKHTTP_HOOK_JS": "okhttp_hook.js",
    "FRIDA_SQLCIPHER_HOOK_JS": "sqlcipher_hook.js",
    "FRIDA_CLIPBOARD_HOOK_JS": "clipboard_hook.js",
    "FRIDA_ACCESSIBILITY_HOOK_JS": "accessibility_hook.js",
}


def test_all_frida_constants_are_nonempty_str() -> None:
    """8 个 Frida JS 常量都必须是非空 str（对外契约：capture.py 直接字符串拼接注入）。"""
    for attr in _FRIDA_JS_FILES:
        value = getattr(cryptohook, attr)
        assert isinstance(value, str), f"{attr} 应为 str"
        assert value, f"{attr} 不应为空"
        assert "Java.perform" in value, f"{attr} 应是 Frida perform 脚本"


def test_frida_constants_match_js_resource_files_verbatim() -> None:
    """外置迁移铁律：每个常量必须与 frida_js/ 下同名 .js 资源**逐字一致**（纯搬运，不改语义）。

    经 importlib.resources 按 bytes 读回资源、UTF-8 解码（无换行翻译），与常量比对全等。
    """
    import importlib.resources

    for attr, fname in _FRIDA_JS_FILES.items():
        res = importlib.resources.files("fxapk.dynamic") / "frida_js" / fname
        disk = res.read_bytes().decode("utf-8")
        assert getattr(cryptohook, attr) == disk, f"{attr} 与 {fname} 内容不一致（迁移应逐字搬运）"


def test_frida_js_resources_are_readable_and_lf_only() -> None:
    """资源必须可经 importlib.resources 读取（装后同样可读），且为 LF-only（无 CR 泄漏）。"""
    import importlib.resources

    for fname in _FRIDA_JS_FILES.values():
        res = importlib.resources.files("fxapk.dynamic") / "frida_js" / fname
        raw = res.read_bytes()
        assert raw, f"{fname} 不应为空"
        assert b"\r" not in raw, f"{fname} 不应含 CR（保持源文件 LF 一致）"


# ---------------------------------------------------------------------------
# P1：make_typed_handler + JS-bridge / 敏感 API 通道
# ---------------------------------------------------------------------------


def test_make_typed_handler_routes_by_type() -> None:
    sink: list[dict[str, Any]] = []
    handler = cryptohook.make_typed_handler(
        sink, cryptohook.JSBRIDGE_MSG_TYPE, cryptohook.normalize_jsbridge_event
    )
    # 本通道消息 → 收
    handler({"type": "send", "payload": {"type": cryptohook.JSBRIDGE_MSG_TYPE, "event": "register", "iface": "android"}}, None)
    # 别的通道（crypto）→ 忽略
    handler({"type": "send", "payload": {"type": cryptohook.CRYPTO_MSG_TYPE, "src": "cipher", "event": "init"}}, None)
    # error → 忽略不抛（typed handler 不记 error）
    handler({"type": "error", "description": "x"}, None)
    assert len(sink) == 1
    assert sink[0]["iface"] == "android"


def test_make_typed_handler_never_raises() -> None:
    sink: list[dict[str, Any]] = []
    handler = cryptohook.make_typed_handler(sink, "apkscan-api", cryptohook.normalize_sensitive_api_event)
    handler("garbage", None)  # type: ignore[arg-type]
    handler(None, None)
    handler({"type": "send", "payload": "notadict"}, None)
    assert sink == []


def test_normalize_jsbridge_event() -> None:
    ev = cryptohook.normalize_jsbridge_event(
        {"type": "x", "event": "register", "iface": "AndroidNative", "object_class": "com.x.Bridge", "methods": "pay,getInfo"}
    )
    assert ev is not None
    assert ev["event"] == "register"
    assert ev["iface"] == "AndroidNative"
    assert ev["methods"] == "pay,getInfo"
    # 缺 iface → None
    assert cryptohook.normalize_jsbridge_event({"event": "register"}) is None


def test_normalize_sensitive_api_event() -> None:
    ev = cryptohook.normalize_sensitive_api_event(
        {"event": "call", "api": "TelephonyManager.getDeviceId", "result_summary": "8601..."}
    )
    assert ev is not None
    assert ev["api"] == "TelephonyManager.getDeviceId"
    assert cryptohook.normalize_sensitive_api_event({"event": "call"}) is None  # 缺 api


def test_jsbridge_hints_from_events() -> None:
    events = [
        {"event": "register", "iface": "android"},
        {"event": "call", "iface": "android", "method": "pay"},
        {"event": "register", "iface": "android"},  # 去重
    ]
    hints = cryptohook.jsbridge_hints_from_events(events)
    assert "android" in hints
    assert "android.pay" in hints
    assert len([h for h in hints if h == "android"]) == 1


def test_sensitive_api_hints_from_events() -> None:
    events = [
        {"api": "TelephonyManager.getDeviceId"},
        {"api": "SmsManager.sendTextMessage"},
        {"api": "TelephonyManager.getDeviceId"},  # 去重
    ]
    hints = cryptohook.sensitive_api_hints_from_events(events)
    assert hints == ["TelephonyManager.getDeviceId", "SmsManager.sendTextMessage"]


def test_frida_p1_hook_js_integrity() -> None:
    jb = cryptohook.FRIDA_JSBRIDGE_HOOK_JS
    assert "Java.perform" in jb
    assert "addJavascriptInterface" in jb
    assert "apkscan-jsbridge" in jb
    api = cryptohook.FRIDA_SENSITIVE_API_HOOK_JS
    assert "getDeviceId" in api
    assert "sendTextMessage" in api
    assert "apkscan-api" in api


# ---------------------------------------------------------------------------
# P3：反检测绕过
# ---------------------------------------------------------------------------


def test_normalize_antidetect_event() -> None:
    ev = cryptohook.normalize_antidetect_event(
        {"type": "x", "kind": "root", "probe": "File.exists: /system/bin/su", "bypassed": True}
    )
    assert ev is not None
    assert ev["kind"] == "root"
    assert ev["bypassed"] is True
    assert cryptohook.normalize_antidetect_event({"kind": "root"}) is None  # 缺 probe
    assert cryptohook.normalize_antidetect_event({"probe": "x"}) is None  # 缺 kind


def test_antidetect_kinds_from_events() -> None:
    events = [
        {"kind": "root", "probe": "su"},
        {"kind": "root", "probe": "magisk"},
        {"kind": "emulator", "probe": "qemu"},
        {"kind": "frida", "probe": "27042"},
    ]
    counts = cryptohook.antidetect_kinds_from_events(events)
    assert counts == {"root": 2, "emulator": 1, "frida": 1}


def test_frida_antidetect_js_integrity() -> None:
    js = cryptohook.FRIDA_ANTIDETECT_JS
    assert "Java.perform" in js
    assert "File" in js and "exists" in js  # File.exists 绕过
    assert "Runtime" in js  # Runtime.exec 拦截
    assert "android.os.Build" in js  # Build 字段伪装
    assert "SystemProperties" in js  # qemu 属性屏蔽
    assert "apkscan-antidetect" in js  # 通道判别值
    assert "su" in js and "qemu" in js and "frida" in js  # 三类检测特征


def test_brand_hints_survive_deeply_nested_json() -> None:
    """★RecursionError 回归（sfind-3f138d1e）：超深嵌套明文不得中断品牌线索抽取。"""
    import base64

    from fxapk.dynamic import cryptohook

    deep = b"[" * 5000 + b"]" * 5000
    event = {"plaintext_b64": base64.b64encode(deep).decode()}
    # 中等深度合法 JSON 仍能取到品牌键；与恶意事件同批时不得被其中断。
    import json as _json

    nested = {"a": {"b": {"webName": "某证券"}}}
    ev2 = {"plaintext_b64": base64.b64encode(_json.dumps(nested).encode()).decode()}
    hints = cryptohook.brand_hints_from_events([event, ev2])
    assert "某证券" in hints


def test_crypto_hook_webview_cryptojs_bridges_via_page_lifecycle_and_console() -> None:
    """crypto_hook.js 须在 onPageStarted/onPageFinished 注入 CryptoJS 包装并经 onConsoleMessage 回传 Frida send()，回传的 key/iv/明文/密文与页面内实际字节一致。"""
    import json as _json
    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js required for synthetic Java bridge execution")
    hook = Path(__file__).parents[1] / "fxapk/dynamic/frida_js/crypto_hook.js"
    harness = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const sent = [], evaluated = [];
let loadUrlEvalCalls = 0;
const webViewLoad = { overload: () => webViewLoad, implementation: null };
const onPageStarted = { overload: () => onPageStarted, implementation: null };
const onPageFinished = { overload: () => onPageFinished, implementation: null };
const onConsoleObj = {};
const onConsoleLegacy = {};
const onConsole = {
  overload: (...sigs) => (sigs.length === 1 ? onConsoleObj : onConsoleLegacy),
};
const ctx = {
  Java: {
    available: true,
    perform: f => f(),
    use: name => {
      if (name === 'android.webkit.WebView') return { loadUrl: webViewLoad };
      if (name === 'android.webkit.WebViewClient') return { onPageStarted, onPageFinished };
      if (name === 'android.webkit.WebChromeClient') return { onConsoleMessage: onConsole };
      throw new Error('skip ' + name);
    },
  },
  send: p => sent.push(p),
  console: { log: () => {} },
  Date,
};
ctx.globalThis = ctx;
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), ctx);
// loadUrl must NOT call evaluateJavascript
const viewForLoad = {
  evaluateJavascript: () => { loadUrlEvalCalls++; },
  loadUrl: () => 'loaded',
};
assert.equal(webViewLoad.implementation.call(viewForLoad, 'https://app.example.test/'), 'loaded');
assert.equal(loadUrlEvalCalls, 0);

// onPageStarted & onPageFinished both inject the wrapper script
const view = { evaluateJavascript: (js) => evaluated.push(js) };
onPageStarted.implementation.call({ onPageStarted: () => {} }, view, 'https://app.example.test/', null);
onPageFinished.implementation.call({ onPageFinished: () => {} }, view, 'https://app.example.test/');
assert.equal(evaluated.length, 2);

// Run the injected snippet in a synthetic WebView page with CryptoJS.AES
const pageLogs = [];
function makeWordArray(buf) {
  return {
    sigBytes: buf.length,
    _buf: buf,
    toString: enc => (enc === 'hex' ? buf.toString('hex') : buf.toString('utf8')),
  };
}
const pageWindow = {
  CryptoJS: {
    enc: {
      Hex: 'hex',
      Utf8: { parse: s => makeWordArray(Buffer.from(s, 'utf8')) },
      Base64: {
        stringify: wa => wa._buf.toString('base64'),
        parse: s => makeWordArray(Buffer.from(s, 'base64')),
      },
    },
    AES: {
      encrypt: (m, k, c) => ({
        ciphertext: makeWordArray(Buffer.from('deadbeefcafebabe0123456789abcdef', 'hex')),
        iv: c && c.iv,
      }),
      decrypt: () => makeWordArray(Buffer.from('{"host":"origin.example.test"}', 'utf8')),
    },
  },
};
const pageCtx = { window: pageWindow, CryptoJS: pageWindow.CryptoJS, console: { log: m => pageLogs.push(String(m)) } };
vm.runInNewContext(evaluated[0], pageCtx);
vm.runInNewContext(evaluated[1], pageCtx); // idempotent on second call
const originals = [];
const iv16 = makeWordArray(Buffer.from('11223344556677889900aabbccddeeff', 'hex'));
const key16 = makeWordArray(Buffer.from('00112233445566778899aabbccddeeff', 'hex'));
const record = s => originals.push(Buffer.from(s, 'utf8').toString('base64'));
const encPlain = [
  '{"cfg":"ok"}',
  null,
  null,
  JSON.stringify({
    host: 'origin.example.test',
    mch_id: '90012345',
    brand: '某证券',
    title: '登录码：６５４３２１',
    channel: 'one_time_code=654321',
    invite_code: 'otp=884422',
    url: 'https://oss.example.test/otp/654321/config.json?OSSAccessKeyId=LTAI5tSyntheticKey&otp=654321#frag',
    '验证码654321': true,
    verification_code: '123 456',
    sms_code: '654321',
    password: 'TestPass99!',
    token: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig123456789',
  }),
  JSON.stringify({
    mch_id: 'one_time_code=654321',
    appid: '654321',
    otp: '654321',
    host: 'otp-654321.example.test',
    domain: 'sms-884422.example.test',
    url: 'https://otp-654321.example.test/config.json?OSSAccessKeyId=LTAI5tSyntheticKey',
  }),
  'mch_id=90012345&verification_code=123+456&otp=654321',
];
pageWindow.CryptoJS.AES.encrypt(encPlain[0], key16, { iv: iv16 });
record(encPlain[0]);
pageWindow.CryptoJS.AES.decrypt(
  { ciphertext: makeWordArray(Buffer.from('deadbeefcafebabe0123456789abcdef', 'hex')) },
  makeWordArray(Buffer.from('0123456789abcdef0123456789abcdef', 'utf8')),
  { iv: iv16 }
);
record('{"host":"origin.example.test"}');
// Raw string passphrase mode must NOT hex-encode passphrase into console.log
pageWindow.CryptoJS.AES.decrypt(
  { ciphertext: makeWordArray(Buffer.from('deadbeefcafebabe0123456789abcdef', 'hex')) },
  'UserPassphrase99!',
  { iv: iv16 }
);
record('{"host":"origin.example.test"}');
for (const plain of encPlain.slice(3)) {
  pageWindow.CryptoJS.AES.encrypt(plain, key16, { iv: iv16 });
  record(plain);
}
assert.equal(pageLogs.length, 6);

// Passphrase mode: neither the passphrase nor its hex reaches the page log line
const passHex = Buffer.from('UserPassphrase99!', 'utf8').toString('hex');
assert.ok(!pageLogs[2].includes('UserPassphrase99!'));
assert.ok(!pageLogs[2].includes(passHex));

// Bridge console logs via WebChromeClient.onConsoleMessage -> Frida send()
let passthroughCount = 0;
const chromeSelf = { onConsoleMessage: () => { passthroughCount++; return false; } };
for (const line of pageLogs) {
  assert.equal(onConsoleObj.implementation.call(chromeSelf, { message: () => line }), true);
}
// Forged console logs: extra fields are not forwarded, well-formed fields are kept, malformed ones are nulled
const spoofedPlain = '{"mch_id":"90012345","title":"登录码：６５４３２１","otp":"654321"}';
const spoofedLine = '[apkscan-cryptojs] ' + JSON.stringify({
  src: 'cryptojs',
  event: 'encrypt',
  key_hex: '00112233445566778899aabbccddeeff',
  iv_hex: '654321',
  ciphertext_hex: '654321',
  plaintext_b64: Buffer.from(spoofedPlain, 'utf8').toString('base64'),
  unexpected_extra: 'drop-me',
});
const malformedLine = '[apkscan-cryptojs] ' + JSON.stringify({
  src: 'cryptojs',
  event: 'encrypt',
  key_hex: 'ab'.repeat(257),
  iv_hex: 'abc',
  ciphertext_hex: 'zz',
  plaintext_b64: '***not-base64***',
});
const foreignLine = '[apkscan-cryptojs] ' + JSON.stringify({ src: 'other', event: 'encrypt', key_hex: '00' });
assert.equal(onConsoleObj.implementation.call(chromeSelf, { message: () => spoofedLine }), true);
assert.equal(onConsoleObj.implementation.call(chromeSelf, { message: () => malformedLine }), true);
assert.equal(onConsoleObj.implementation.call(chromeSelf, { message: () => foreignLine }), true);
// Unrelated console message passes through
assert.equal(onConsoleObj.implementation.call(chromeSelf, { message: () => 'normal log' }), false);
assert.equal(passthroughCount, 1);
process.stdout.write(JSON.stringify({ sent, originals, spoofedPlain }));
"""
    completed = subprocess.run(
        [node, "-e", harness, str(hook)],
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=True,
    )
    result = _json.loads(completed.stdout)
    events = result["sent"]
    originals = result["originals"]
    assert len(events) == 8
    norms = [cryptohook.normalize_crypto_event(ev) for ev in events]
    assert all(n is not None for n in norms)
    norm0, norm1, norm2, norm3, norm4, norm5, norm6, norm7 = (
        norms[0], norms[1], norms[2], norms[3], norms[4], norms[5], norms[6], norms[7]
    )
    assert norm0 is not None and norm1 is not None and norm2 is not None and norm3 is not None
    assert norm4 is not None and norm5 is not None and norm6 is not None and norm7 is not None
    for index, ev in enumerate(events[:6]):
        assert base64.b64decode(ev["plaintext_b64"]) == base64.b64decode(originals[index])
    assert norm0["src"] == "cryptojs" and norm0["event"] == "encrypt" and norm0["opmode"] == 1
    assert norm0["key_hex"] == "00112233445566778899aabbccddeeff"
    assert norm0["iv_hex"] == "11223344556677889900aabbccddeeff"
    assert norm0["ciphertext_hex"] == "deadbeefcafebabe0123456789abcdef"
    assert base64.b64decode(norm0["plaintext_b64"]) == b'{"cfg":"ok"}'
    assert norm1["src"] == "cryptojs" and norm1["event"] == "decrypt" and norm1["opmode"] == 2
    assert norm1["key_hex"] == b"0123456789abcdef0123456789abcdef".hex()
    assert base64.b64decode(norm1["plaintext_b64"]) == b'{"host":"origin.example.test"}'
    # Raw string passphrase mode omits key_hex
    assert norm2["key_hex"] is None
    assert base64.b64decode(norm2["plaintext_b64"]) == b'{"host":"origin.example.test"}'
    assert base64.b64decode(norm5["plaintext_b64"]) == b"mch_id=90012345&verification_code=123+456&otp=654321"
    # Forged console payload: extra keys are not forwarded, well-formed fields are kept verbatim
    assert "unexpected_extra" not in events[6]
    assert norm6["key_hex"] == "00112233445566778899aabbccddeeff"
    assert norm6["iv_hex"] == "654321"
    assert norm6["ciphertext_hex"] == "654321"
    assert base64.b64decode(norm6["plaintext_b64"]).decode("utf-8") == result["spoofedPlain"]
    # Malformed console payload: every field fails format validation and is nulled
    assert norm7["key_hex"] is None
    assert norm7["iv_hex"] is None
    assert norm7["ciphertext_hex"] is None
    assert norm7["plaintext_b64"] is None


def test_crypto_hook_webview_cryptojs_preserves_utf8_aes_keys_and_c2_config_payloads() -> None:
    """WebView CryptoJS 回传保留含 secret/token 词根的 UTF-8 AES 密钥，解密出的 C2 配置明文与实际字节一致。"""
    import json as _json
    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js required for synthetic Java bridge execution")
    hook = Path(__file__).parents[1] / "fxapk/dynamic/frida_js/crypto_hook.js"
    harness = r"""
const fs = require('fs'), vm = require('vm');
const sent = [], evaluated = [];
const H = 'https' + '://';
const W = 'wss' + '://';
const webViewLoad = { overload: () => webViewLoad, implementation: null };
const onPageStarted = { overload: () => onPageStarted, implementation: null };
const onPageFinished = { overload: () => onPageFinished, implementation: null };
const onConsoleObj = {};
const onConsoleLegacy = {};
const onConsole = { overload: (...sigs) => (sigs.length === 1 ? onConsoleObj : onConsoleLegacy) };
const ctx = {
  Java: {
    available: true,
    perform: f => f(),
    use: name => {
      if (name === 'android.webkit.WebView') return { loadUrl: webViewLoad };
      if (name === 'android.webkit.WebViewClient') return { onPageStarted, onPageFinished };
      if (name === 'android.webkit.WebChromeClient') return { onConsoleMessage: onConsole };
      throw new Error('skip ' + name);
    },
  },
  send: p => sent.push(p),
  console: { log: () => {} },
  Date,
};
ctx.globalThis = ctx;
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), ctx);
const view = { evaluateJavascript: js => evaluated.push(js) };
onPageStarted.implementation.call({ onPageStarted: () => {} }, view, H + 'app.example.test/', null);

const pageLogs = [];
function makeWordArray(buf) {
  return {
    sigBytes: buf.length,
    _buf: buf,
    toString: enc => (enc === 'hex' ? buf.toString('hex') : buf.toString('utf8')),
  };
}
const c2Config = JSON.stringify({
  code: 200,
  api_url: H + 'api2026.c2-node.example.test:8444/v2/tenant_bucket_01/bootstrap.json?channel=ch_android_01&invite_code=VIP8899&agent_id=ag_10086&q-ak=AKIDTestKey12345678&otp=654321',
  ws_endpoints: [
    W + 'ws2026.c2-node.example.test:9443/v1/stream',
    H + '[2001:db8::1]:2083/api/v3/ping',
  ],
  oss_bucket: 'prod-bucket-2026',
  gateway_port: 8444,
  invite_code: 'VIP8899',
  channel: 'ch_android_01',
  agent_id: 'ag_10086',
  otp: '654321',
  password: 'UserLoginPass99!',
});
const pageWindow = {
  CryptoJS: {
    enc: {
      Hex: 'hex',
      Utf8: { parse: s => makeWordArray(Buffer.from(s, 'utf8')) },
      Base64: {
        stringify: wa => wa._buf.toString('base64'),
        parse: s => makeWordArray(Buffer.from(s, 'base64')),
      },
    },
    AES: {
      encrypt: (_m, _k, c) => ({
        ciphertext: makeWordArray(Buffer.from('deadbeefcafebabe0123456789abcdef', 'hex')),
        iv: c && c.iv,
      }),
      decrypt: () => makeWordArray(Buffer.from(c2Config, 'utf8')),
    },
  },
};
vm.runInNewContext(evaluated[0], {
  window: pageWindow,
  CryptoJS: pageWindow.CryptoJS,
  console: { log: m => pageLogs.push(String(m)) },
});
pageWindow.CryptoJS.AES.decrypt(
  { ciphertext: makeWordArray(Buffer.from('deadbeefcafebabe0123456789abcdef', 'hex')) },
  makeWordArray(Buffer.from('my_secret_key_16', 'utf8')),
  { iv: makeWordArray(Buffer.from('app_token_iv1234', 'utf8')) }
);
for (const line of pageLogs) {
  onConsoleObj.implementation.call({ onConsoleMessage: () => false }, { message: () => line });
}
process.stdout.write(JSON.stringify({ sent, c2Config }));
"""
    completed = subprocess.run(
        [node, "-e", harness, str(hook)],
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=True,
    )
    result = _json.loads(completed.stdout)
    events = result["sent"]
    assert len(events) == 1
    norm = cryptohook.normalize_crypto_event(events[0])
    assert norm is not None
    assert norm["key_hex"] == b"my_secret_key_16".hex()
    assert norm["iv_hex"] == b"app_token_iv1234".hex()
    assert base64.b64decode(norm["plaintext_b64"]) == result["c2Config"].encode("utf-8")


def test_crypto_hook_webview_cryptojs_returns_exact_bytes_for_all_payload_shapes() -> None:
    """各种形态的明文与密钥都按实际字节回传：大于 4096 字符、非 ASCII 键、非 JSON 文本、二进制、含口令词根或非标准长度的密钥；超过 64 KiB 时截断并登记截断。"""
    import json as _json
    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js required for synthetic Java bridge execution")
    hook = Path(__file__).parents[1] / "fxapk/dynamic/frida_js/crypto_hook.js"
    harness = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const sent = [], evaluated = [], truncated = [];
const H = 'https' + '://';
const M = 'mqtts' + '://';
const webViewLoad = { overload: () => webViewLoad, implementation: null };
const onPageStarted = { overload: () => onPageStarted, implementation: null };
const onPageFinished = { overload: () => onPageFinished, implementation: null };
const onConsoleObj = {};
const onConsoleLegacy = {};
const onConsole = { overload: (...sigs) => (sigs.length === 1 ? onConsoleObj : onConsoleLegacy) };
const ctx = {
  Java: {
    available: true,
    perform: f => f(),
    use: name => {
      if (name === 'android.webkit.WebView') return { loadUrl: webViewLoad };
      if (name === 'android.webkit.WebViewClient') return { onPageStarted, onPageFinished };
      if (name === 'android.webkit.WebChromeClient') return { onConsoleMessage: onConsole };
      throw new Error('skip ' + name);
    },
  },
  send: p => sent.push(p),
  console: { log: () => {} },
  Date,
};
ctx.globalThis = ctx;
ctx.__fxapkProbeCoverage = {
  perform: (_f, cb) => cb(),
  attempted() {},
  installed() {},
  registrationError() {},
  trigger() {},
  drop() {},
  truncated: (a, b) => truncated.push(a + '/' + b),
};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), ctx);
onPageStarted.implementation.call({ onPageStarted: () => {} }, { evaluateJavascript: js => evaluated.push(js) }, H + 'app.example.test/', null);

const pageLogs = [];
function makeWordArray(buf) {
  return { sigBytes: buf.length, _buf: buf, toString: enc => (enc === 'hex' ? buf.toString('hex') : buf.toString('utf8')) };
}
const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.sig987654321';
const payload = JSON.stringify({
  code: 654321,
  ok_code: 200,
  c2_port: 123456,
  real_port: 8883,
  phone_num: 13800138000,
  nums: [1, 13800138000, 654321, 1700000000],
  passphrase: 'DerivedPassphrase!',
  userToken: 'tok_secret_value',
  authCookie: 'SID=secret',
  payPin: '998877',
  agent_id: 88,
  channel: 'bootpage_v2',
  appid: 'iotplatform_devcode_01',
  url: [
    H + 'c2.example.test:8443/bootpage/devcode?appid=wx9988776655&token=' + jwt + '&redirect=' + encodeURIComponent(H + 'admin:Secret99@cb.example.test/hook#sid=1') + '#id_token=' + jwt,
    M + 'u:p@broker.example.test:8883/topic#frag',
  ],
  leaked_multi: 'servers=' + H + 'u:p@a.example.test/#f,' + H + 'b.example.test',
});
let nextPlain = Buffer.alloc(0);
let nextCipher = Buffer.from('deadbeefcafebabe0123456789abcdef', 'hex');
const pageWindow = {
  CryptoJS: {
    enc: {
      Hex: 'hex',
      Utf8: { parse: s => makeWordArray(Buffer.from(s, 'utf8')) },
      Base64: { stringify: wa => wa._buf.toString('base64'), parse: s => makeWordArray(Buffer.from(s, 'base64')) },
    },
    AES: {
      encrypt: (_m, _k, c) => ({ ciphertext: makeWordArray(nextCipher), iv: c && c.iv }),
      decrypt: () => makeWordArray(nextPlain),
    },
  },
};
vm.runInNewContext(evaluated[0], { window: pageWindow, CryptoJS: pageWindow.CryptoJS, console: { log: m => pageLogs.push(String(m)) } });
const defKey = Buffer.from('0123456789abcdef', 'utf8');
const defIv = Buffer.from('abcdef0123456789', 'utf8');
const cipherIn = { ciphertext: makeWordArray(Buffer.from('deadbeefcafebabe0123456789abcdef', 'hex')) };
const originals = [], truncLens = [];
let fed = 0;
function feed() {
  for (; fed < pageLogs.length; fed++) {
    onConsoleObj.implementation.call({ onConsoleMessage: () => false }, { message: () => pageLogs[fed] });
  }
  truncLens.push(truncated.length);
}
function decrypt(plain, key, iv) {
  nextPlain = plain;
  originals.push(plain.toString('base64'));
  pageWindow.CryptoJS.AES.decrypt(cipherIn, makeWordArray(key || defKey), { iv: makeWordArray(iv || defIv) });
  feed();
}
function encrypt(message, cipher) {
  nextCipher = cipher || Buffer.from('deadbeefcafebabe0123456789abcdef', 'hex');
  originals.push(Buffer.from(message, 'utf8').toString('base64'));
  pageWindow.CryptoJS.AES.encrypt(message, makeWordArray(defKey), { iv: makeWordArray(defIv) });
  feed();
}
const domains = Array.from({ length: 150 }, (_, i) => H + 'api' + i + '.cdn-node.example.test/v1/gw');
const bigJson = JSON.stringify({ code: 0, data: { domains } });
assert.ok(bigJson.length > 4096);
const smuggleKey = Buffer.concat([Buffer.from('pwd=12345678901', 'ascii'), Buffer.from([0xff])]);
const smuggleIv = Buffer.from('{"otp":"654321"}', 'utf8');
decrypt(Buffer.from(payload, 'utf8'), smuggleKey, smuggleIv);
decrypt(Buffer.from(bigJson, 'utf8'));
decrypt(Buffer.from(JSON.stringify({ '主域名': 'origin.example.test', '备用': ['b1.example.test'], uid: 1234567, room_id: 88231 }), 'utf8'));
decrypt(Buffer.from('server=im.example.test;port=9443;path=/ws', 'utf8'));
decrypt(Buffer.from(Array.from({ length: 300 }, (_, i) => (i * 37 + 0x80) & 0xff)));
decrypt(Buffer.from('{"a":1}', 'utf8'), Buffer.from('1234567890', 'utf8'));
encrypt('{"名称":"某证券"}');
decrypt(Buffer.alloc(100000, 0x41));
encrypt('{"a":1}', Buffer.alloc(70000, 0xab));
assert.deepEqual(truncLens.slice(0, 7), [0, 0, 0, 0, 0, 0, 0]);
process.stdout.write(JSON.stringify({ sent, originals, truncLens, truncated, smuggleKey: smuggleKey.toString('hex'), smuggleIv: smuggleIv.toString('hex') }));
"""
    completed = subprocess.run(
        [node, "-e", harness, str(hook)],
        capture_output=True, text=True, encoding="utf-8", timeout=20, check=True,
    )
    result = _json.loads(completed.stdout)
    events = result["sent"]
    originals = [base64.b64decode(item) for item in result["originals"]]
    assert len(events) == 9
    assert result["truncLens"] == [0, 0, 0, 0, 0, 0, 0, 1, 2]
    assert result["truncated"] == ["crypto/events", "crypto/events"]
    for ev in events:
        assert cryptohook.normalize_crypto_event(ev) is not None
    for index in range(7):
        assert base64.b64decode(events[index]["plaintext_b64"]) == originals[index]
    assert len(originals[1].decode("utf-8")) > 4096
    assert events[0]["key_hex"] == result["smuggleKey"]
    assert events[0]["iv_hex"] == result["smuggleIv"]
    assert events[5]["key_hex"] == b"1234567890".hex()
    assert events[6]["event"] == "encrypt"
    assert base64.b64decode(events[6]["plaintext_b64"]) == '{"名称":"某证券"}'.encode("utf-8")
    assert len(originals[7]) == 100000
    assert base64.b64decode(events[7]["plaintext_b64"]) == originals[7][:65535]
    assert len(base64.b64decode(events[7]["plaintext_b64"])) == 65535
    assert base64.b64decode(events[8]["plaintext_b64"]) == b'{"a":1}'
    assert len(events[8]["ciphertext_hex"]) == 131072
    assert events[8]["ciphertext_hex"] == "ab" * 65536

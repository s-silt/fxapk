"""crypto_recipe 分析器（C5a）单测。

覆盖：
- 配方提取命中（合成 JS）：CryptoJS + 硬编码 key + iv 推导 + 信封字段 → CRYPTO_RECIPE lead
  + meta["crypto_recipe"] 各字段正确。
- 本地真样本真值验证（skipif 保护，无样本环境不挂）：key / AES / iv 含 md5。
- 无 CryptoJS → 不产配方。
- 规则缺失走兜底：monkeypatch load_rules 返回 {} 仍正确提取。
全程 type hints。
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from fxapk.analyzers import crypto_recipe as cr
from fxapk.analyzers.crypto_recipe import CryptoRecipeAnalyzer
from fxapk.core.models import LeadCategory
from tests.conftest import FakeContext

# 真样本 ground-truth 的期望 key 不写进仓库：由本地环境变量注入，未设则跳过该用例。
_EXPECTED_KEY = os.environ.get("FXAPK_GROUNDTRUTH_KEY", "")
_GROUNDTRUTH_APKS = sorted((Path(__file__).resolve().parent.parent / "ybku").glob("*.apk"))

# 合成 JS：CryptoJS AES-CFB/Pkcs7 + 硬编码 key（utf8）+ iv=MD5(key+ts).substring(0,16)
# + 请求信封 {timestamp,data} —— 复刻真样本形态（值是合成的，不是真 key）。
_SYNTHETIC_JS = """
var cu = CryptoJS;
var wl = "0123456789abcdef0123456789abcdef";
function vu(e){ return cu.MD5(e).toString().substring(0,16); }
function yu(e,t,n){
  const i=cu.enc.Utf8.parse(t), o=cu.enc.Utf8.parse(n);
  return cu.AES.decrypt(e,i,{iv:o,mode:cu.mode.CFB,padding:cu.pad.Pkcs7}).toString(cu.enc.Utf8);
}
request.use((async e=>{
  const t=function(e,t){
    const n=(new Date).getTime(), i=vu(t+n), o=cu.enc.Utf8.parse(t), r=cu.enc.Utf8.parse(i);
    return {timestamp:n, data:cu.AES.encrypt(e,o,{iv:r,mode:cu.mode.CFB,padding:cu.pad.Pkcs7}).toString()};
  }(JSON.stringify(e.data), wl);
  e.data={data:t.data, timestamp:t.timestamp};
}));
"""


def _ctx_with_js(js: str, path: str = "assets/apps/__UNI__X/www/app-service.js") -> FakeContext:
    return FakeContext(files={path: js.encode("utf-8")})


# ---------------------------------------------------------------------------
# 配方提取命中（合成 JS）
# ---------------------------------------------------------------------------


def test_recipe_extracted_from_synthetic_js() -> None:
    ctx = _ctx_with_js(_SYNTHETIC_JS)
    result = CryptoRecipeAnalyzer().analyze(ctx)

    leads = [l for l in result.leads if l.category == LeadCategory.CRYPTO_RECIPE]
    assert len(leads) == 1
    assert leads[0].advice == "建议调证"

    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert meta["algo"] == "AES"
    assert meta["mode"] == "CFB"
    assert meta["padding"] == "Pkcs7"
    assert meta["key_encoding"] == "utf8"
    assert meta["iv_derive"] == "md5(key+ts)[:16]"
    assert meta["key"] == "0123456789abcdef0123456789abcdef"
    assert "data" in meta["envelope_fields"]
    assert "timestamp" in meta["envelope_fields"]
    assert meta["payload_encoding"] == "base64"
    assert result.meta.get("crypto_recipe_count") == 1


def test_recipe_emits_finding() -> None:
    ctx = _ctx_with_js(_SYNTHETIC_JS)
    result = CryptoRecipeAnalyzer().analyze(ctx)
    findings = [f for f in result.findings if f.id == cr.FINDING_RECIPE]
    assert len(findings) == 1
    assert findings[0].severity.value == "HIGH"
    assert findings[0].category == "crypto"


def test_recipe_lead_value_masks_key() -> None:
    """Lead.value 摘要不暴露完整 key（首尾各 4 字符 + …）。"""
    ctx = _ctx_with_js(_SYNTHETIC_JS)
    result = CryptoRecipeAnalyzer().analyze(ctx)
    lead = next(l for l in result.leads if l.category == LeadCategory.CRYPTO_RECIPE)
    assert "0123…cdef" in lead.value
    assert "0123456789abcdef0123456789abcdef" not in lead.value


# ---------------------------------------------------------------------------
# 负样本 / 兜底
# ---------------------------------------------------------------------------


def test_no_recipe_when_no_cryptojs() -> None:
    """纯端点 JS（无 CryptoJS） → 不产配方 lead / meta。"""
    js = 'var api="https://pay.example.com/notify"; fetch(api);'
    ctx = _ctx_with_js(js)
    result = CryptoRecipeAnalyzer().analyze(ctx)
    assert not [l for l in result.leads if l.category == LeadCategory.CRYPTO_RECIPE]
    assert "crypto_recipe" not in result.meta


def test_no_recipe_when_cryptojs_but_no_key() -> None:
    """有 CryptoJS token 但无硬编码 key 常量 → 不产配方（is_usable=False）。"""
    js = "var x = CryptoJS.AES.encrypt(data, someVar, {mode:CryptoJS.mode.CFB});"
    ctx = _ctx_with_js(js)
    result = CryptoRecipeAnalyzer().analyze(ctx)
    assert "crypto_recipe" not in result.meta


def test_rules_missing_falls_back_to_builtin(monkeypatch: pytest.MonkeyPatch) -> None:
    """load_rules 返回 {} → 仍用内置 token 正确提取。"""
    monkeypatch.setattr(cr, "load_rules", lambda name: {})
    ctx = _ctx_with_js(_SYNTHETIC_JS)
    result = CryptoRecipeAnalyzer().analyze(ctx)
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert meta["algo"] == "AES"
    assert meta["key"] == "0123456789abcdef0123456789abcdef"


def test_analyzer_never_raises_on_bad_files(monkeypatch: pytest.MonkeyPatch) -> None:
    """list_files 抛异常 → analyze 不崩，返回空配方。"""

    class _BoomCtx(FakeContext):
        def list_files(self) -> list[str]:
            raise RuntimeError("boom")

    result = CryptoRecipeAnalyzer().analyze(_BoomCtx())
    assert "crypto_recipe" not in result.meta


def test_hex_key_encoding_detected() -> None:
    """key 经 enc.Hex.parse 包裹 → key_encoding=hex。"""
    js = """
    var CryptoJS;
    var hk = "00112233445566778899aabbccddeeff";
    var i = CryptoJS.enc.Hex.parse(hk);
    var ct = CryptoJS.AES.encrypt(plain, i, {mode:CryptoJS.mode.CBC, padding:CryptoJS.pad.Pkcs7});
    """
    ctx = _ctx_with_js(js)
    result = CryptoRecipeAnalyzer().analyze(ctx)
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert meta["key_encoding"] == "hex"
    assert meta["mode"] == "CBC"


# ---------------------------------------------------------------------------
# 泛化：放宽 key 变量名长度（未/半混淆 bundle）+ iv 推导真识别（fixed/same_as_key/unknown）
# ---------------------------------------------------------------------------


def test_recipe_extracted_with_long_key_varname() -> None:
    """未混淆 bundle：key 变量名 >4 字符（secretKey）仍能命中（修复前 1..4 漏抓）。"""
    js = """
    var CryptoJS;
    var secretKey = "0123456789abcdef0123456789abcdef";
    var k = CryptoJS.enc.Utf8.parse(secretKey);
    function vu(e){ return CryptoJS.MD5(e).toString().substring(0,16); }
    var ct = CryptoJS.AES.encrypt(plain, k,
        {iv: CryptoJS.enc.Utf8.parse(vu(secretKey)), mode:CryptoJS.mode.CFB, padding:CryptoJS.pad.Pkcs7});
    """
    ctx = _ctx_with_js(js)
    result = CryptoRecipeAnalyzer().analyze(ctx)
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert meta["key"] == "0123456789abcdef0123456789abcdef"
    assert meta["algo"] == "AES"
    assert meta["iv_derive"] == "md5(key+ts)[:16]"


def test_iv_derive_fixed_detected() -> None:
    """固定 iv（iv:enc.Utf8.parse("字面量")）→ iv_derive=fixed + iv_value，不再误标 md5。"""
    js = """
    var CryptoJS;
    var kk = "0123456789abcdef0123456789abcdef";
    var key = CryptoJS.enc.Utf8.parse(kk);
    var ct = CryptoJS.AES.encrypt(plain, key,
        {iv: CryptoJS.enc.Utf8.parse("1234567890abcdef"), mode:CryptoJS.mode.CBC, padding:CryptoJS.pad.Pkcs7});
    """
    ctx = _ctx_with_js(js)
    result = CryptoRecipeAnalyzer().analyze(ctx)
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert meta["iv_derive"] == "fixed"
    assert meta["iv_value"] == "1234567890abcdef"


def test_iv_md5_full_text_false_positive_not_misclassified() -> None:
    """全文出现 MD5(签名用) + timestamp，但 iv 实为固定字面量 → 必须判 fixed，不被误标 md5(key+ts)。

    A1 回归锁：CryptoJS bundle 必带 MD5 函数、业务必有 timestamp，旧的"全文 MD5+ts 即判 md5
    派生"兜底会把这种样本误标，使 C5b 用错 iv 解出"看似成功实则错误"的明文。
    """
    js = """
    var CryptoJS;
    var ts = Date.now();                       // timestamp 提示
    var sign = CryptoJS.MD5(payload + ts);     // MD5 仅用于签名，与 iv 无关、无 substring(0,16)
    var kk = "0123456789abcdef0123456789abcdef";
    var key = CryptoJS.enc.Utf8.parse(kk);
    var ct = CryptoJS.AES.encrypt(plain, key,
        {iv: CryptoJS.enc.Utf8.parse("1234567890abcdef"), mode:CryptoJS.mode.CBC, padding:CryptoJS.pad.Pkcs7});
    """
    ctx = _ctx_with_js(js)
    result = CryptoRecipeAnalyzer().analyze(ctx)
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert meta["iv_derive"] == "fixed"  # 正确识别固定 iv
    assert meta["iv_value"] == "1234567890abcdef"


def test_iv_derive_same_as_key_detected() -> None:
    """iv 与 key 用同一变量 → iv_derive=same_as_key，不再误标 md5。"""
    js = """
    var CryptoJS;
    var kk = "0123456789abcdef0123456789abcdef";
    var key = CryptoJS.enc.Utf8.parse(kk);
    var ct = CryptoJS.AES.encrypt(plain, key,
        {iv: CryptoJS.enc.Utf8.parse(kk), mode:CryptoJS.mode.CBC, padding:CryptoJS.pad.Pkcs7});
    """
    ctx = _ctx_with_js(js)
    result = CryptoRecipeAnalyzer().analyze(ctx)
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert meta["iv_derive"] == "same_as_key"


def test_iv_derive_unknown_when_no_md5_no_iv() -> None:
    """无 md5、无 iv 字面量、iv 非同 key → iv_derive=unknown（不伪造 md5 推导）。"""
    js = """
    var CryptoJS;
    var kk = "0123456789abcdef0123456789abcdef";
    var key = CryptoJS.enc.Utf8.parse(kk);
    var ivv = CryptoJS.lib.WordArray.random(16);
    var ct = CryptoJS.AES.encrypt(plain, key,
        {iv: ivv, mode:CryptoJS.mode.CBC, padding:CryptoJS.pad.Pkcs7});
    """
    ctx = _ctx_with_js(js)
    result = CryptoRecipeAnalyzer().analyze(ctx)
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert meta["iv_derive"] == "unknown"
    assert meta["decode_eligible"] is False


# ---------------------------------------------------------------------------
# 本地真样本真值验证（skipif 保护）
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _GROUNDTRUTH_APKS or not _EXPECTED_KEY,
    reason="本地无样本、或未设 FXAPK_GROUNDTRUTH_KEY，跳过真值验证",
)
def test_groundtruth_key_extracted() -> None:
    from fxapk.core.apk import ApkParseError, load_apk
    from fxapk.core.models import AnalysisConfig

    # 遍历本地 ybku/ 下的样本，找出产出目标加密配方的那个（按 key 定位，不硬编码样本文件名）。
    loaded_any = False
    for apk in _GROUNDTRUTH_APKS:
        try:
            ctx = load_apk(str(apk), AnalysisConfig(online=False))
        except ApkParseError:
            continue  # 结构非法/无法解析的本地样本跳过，不算失败
        loaded_any = True
        result = CryptoRecipeAnalyzer().analyze(ctx)
        meta = result.meta.get("crypto_recipe")
        if not isinstance(meta, dict) or meta.get("key") != _EXPECTED_KEY:
            continue
        assert meta["algo"] == "AES"
        assert meta["mode"] == "CFB"
        assert meta["padding"] == "Pkcs7"
        assert meta["key_encoding"] == "utf8"
        assert "md5" in meta["iv_derive"]
        assert "app-service.js" in meta["source"]

        leads = [l for l in result.leads if l.category == LeadCategory.CRYPTO_RECIPE]
        assert len(leads) == 1
        return

    if not loaded_any:
        pytest.skip("本地样本均无法解析（结构非法），跳过真值验证")
    pytest.skip("本地样本中未找到目标加密配方")


# ---------------------------------------------------------------------------
# 大文件不再截断：>8MB 的 bundle 仍能提取配方（改前截断到前 8MB 会漏后段信号）
# + 不刷吓人 WARNING（问题 3 同因覆盖到 crypto_recipe）
# ---------------------------------------------------------------------------


def test_recipe_extracted_when_signals_after_8mb() -> None:
    """配方信号整体落在 8MB 之后仍被提取（改前截断到前 8MB 会整段漏掉）。

    crypto_recipe 靠「加密调用 + 硬编码 key + iv 推导」跨全文相关性聚合，不分块；本测验证
    去掉 8MB 截断后整文件一次扫完，后段信号不丢。
    """
    pad = b"// benign padding\n" * (9 * 1024 * 1024 // 18)  # ~9MB 良性填充
    js = pad + _SYNTHETIC_JS.encode("utf-8")
    ctx = FakeContext(files={"assets/apps/__UNI__X/www/app-service.js": js})
    result = CryptoRecipeAnalyzer().analyze(ctx)
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert meta["algo"] == "AES"
    assert meta["key"] == "0123456789abcdef0123456789abcdef"
    assert meta["mode"] == "CFB"


def test_large_file_no_truncation_warning(caplog: pytest.LogCaptureFixture) -> None:
    """大文件不再打「文件超过上限/仅扫前段」WARNING（吓新手的噪声已删）。"""
    import logging

    pad = b"z" * (9 * 1024 * 1024)
    js = pad + _SYNTHETIC_JS.encode("utf-8")
    ctx = FakeContext(files={"assets/apps/__UNI__X/www/app-service.js": js})
    with caplog.at_level(logging.WARNING, logger="fxapk.analyzers.crypto_recipe"):
        CryptoRecipeAnalyzer().analyze(ctx)
    assert not any(
        "仅扫前段" in r.message or "文件超过上限" in r.message for r in caplog.records
    )


def test_read_text_truncates_oversized_file(monkeypatch) -> None:
    """★回归（codex 全库审计 P1）：超扫描上限的 JS/HTML 只 decode+扫前 N 字节，不整解码 ≤500MB 打爆内存/CPU。"""

    class _Ctx:
        def read_file(self, path: str) -> bytes:
            return b"A" * 100

    monkeypatch.setattr(cr, "_MAX_SCAN_BYTES", 10)
    assert CryptoRecipeAnalyzer()._read_text(_Ctx(), "x.js") == "A" * 10  # 截断到 10 字节（无修复则返回 100 字符）


# ---------------------------------------------------------------------------
# NX-1A：Java / Kotlin javax.crypto.Cipher AES(ECB/CBC/GCM) 静态同调用点提取
# ---------------------------------------------------------------------------


class _BoundedJavaFixture(FakeContext):
    def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
        payload = self._files.get(path)
        if payload is None:
            return None, "unavailable_context"
        if len(payload) > max_bytes:
            return None, "actual_over_cap"
        return payload, None


def _fixture_jca_imports(text: str) -> str:
    if "import javax.crypto" in text:
        return text
    return (
        "import javax.crypto.Cipher;\n"
        "import javax.crypto.spec.SecretKeySpec;\n"
        "import javax.crypto.spec.IvParameterSpec;\n"
        "import javax.crypto.spec.GCMParameterSpec;\n"
        + text
    )


def _ctx_with_files(files: dict[str, str]) -> FakeContext:
    return _BoundedJavaFixture(files={
        p: (_fixture_jca_imports(text) if p.endswith((".java", ".kt")) else text).encode("utf-8")
        for p, text in files.items()
    })


def test_is_target_accepts_java_and_kotlin_alongside_js() -> None:
    assert CryptoRecipeAnalyzer._is_target("assets/app.js") is True
    assert CryptoRecipeAnalyzer._is_target("sources/com/example/Crypto.java") is True
    assert CryptoRecipeAnalyzer._is_target("com/example/Crypto.kt") is True
    assert CryptoRecipeAnalyzer._is_target("res/drawable/logo.png") is False
    assert CryptoRecipeAnalyzer._is_target("assets/config.json") is False


def test_java_cipher_aes_ecb_cbc_gcm_extracted_and_roundtrips() -> None:
    """Java 同调用点 AES ECB/CBC/GCM（含 Base64、字节数组与静态 AAD）提取并按强度排序。"""
    import base64

    from fxapk.core.appcrypto import CryptoRecipe, decrypt_bytes, recipes_from_meta

    b64_key = base64.b64encode(b"0123456789abcdef").decode("ascii")
    b64_nonce = base64.b64encode(b"gcmnonce1234").decode("ascii")
    java_src = f"""
    package com.example.net;
    import android.util.Base64;
    import java.nio.charset.StandardCharsets;
    import javax.crypto.Cipher;
    import javax.crypto.spec.GCMParameterSpec;
    import javax.crypto.spec.IvParameterSpec;
    import javax.crypto.spec.SecretKeySpec;

    public class ApiCrypto {{
        private static final String ECB_KEY = "ecbkey0123456789";

        public byte[] decEcb(byte[] ct) throws Exception {{
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(ECB_KEY.getBytes(StandardCharsets.UTF_8), "AES"));
            return c.doFinal(ct);
        }}

        public byte[] decCbc(byte[] ct) throws Exception {{
            byte[] keyBytes = Base64.decode("{b64_key}", Base64.NO_WRAP);
            byte[] ivBytes = new byte[] {{
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
            }};
            SecretKeySpec ks = new SecretKeySpec(keyBytes, "AES");
            IvParameterSpec iv = new IvParameterSpec(ivBytes);
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, ks, iv);
            return cipher.doFinal(ct);
        }}

        public byte[] decGcm(byte[] ct) throws Exception {{
            byte[] keyBytes = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
            byte[] nonce = Base64.decode("{b64_nonce}", Base64.NO_WRAP);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(128, nonce));
            c.updateAAD("cfg-v1".getBytes(StandardCharsets.UTF_8));
            return c.doFinal(ct);
        }}
    }}
    """
    result = CryptoRecipeAnalyzer().analyze(
        _ctx_with_files({"sources/com/example/net/ApiCrypto.java": java_src})
    )
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert result.meta.get("crypto_recipe_count") == 3
    recipes_raw = meta.get("recipes")
    assert isinstance(recipes_raw, list) and len(recipes_raw) == 3

    # 确定性排序：GCM > CBC > ECB；顶层与 recipes[0] 一致。
    assert [r["mode"] for r in recipes_raw] == ["GCM", "CBC", "ECB"]
    assert meta["mode"] == "GCM"
    assert meta["padding"] == "NoPadding"
    assert meta["gcm_tag_bits"] == 128
    assert meta["aad"] == "cfg-v1"
    assert meta["origin"] == "javax.crypto.Cipher"

    parsed_recipes = recipes_from_meta(meta)
    assert [r.mode for r in parsed_recipes] == ["GCM", "CBC", "ECB"]
    top_recipe = CryptoRecipe.from_meta(meta)
    assert top_recipe is not None
    assert top_recipe.mode == "GCM" and top_recipe.decode_eligible is True
    assert meta["source_kind"] == "apk_source"
    assert meta["source_sha256"] == hashlib.sha256(java_src.encode()).hexdigest()
    assert meta["source_call_offset_unit"] == "unicode_codepoint"

    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    gcm_key = b"0123456789abcdef0123456789abcdef"
    gcm_nonce = b"gcmnonce1234"
    enc = Cipher(algorithms.AES(gcm_key), modes.GCM(gcm_nonce)).encryptor()
    enc.authenticate_additional_data(b"cfg-v1")
    ct = enc.update(b'{"api":"https://cfg.example.com"}') + enc.finalize() + enc.tag
    assert decrypt_bytes(ct, top_recipe) == b'{"api":"https://cfg.example.com"}'
    from fxapk.config.decode import decode_config_blob
    decoded = decode_config_blob(ct, recipes=meta)
    assert decoded.decoded is True
    assert decoded.domains == ("cfg.example.com",)


def test_kotlin_explicit_base64_import_and_direct_init_extracted() -> None:
    """Use explicit JCA/JDK imports; do not infer a Kotlin package receiver."""
    kt_src = """
    package com.example.kt
    import java.util.Base64
    import javax.crypto.Cipher
    import javax.crypto.spec.GCMParameterSpec
    import javax.crypto.spec.SecretKeySpec

    class ConfigBox {
        companion object {
            private const val TRANS = "AES/GCM/NoPadding"
        }

        fun open(ct: ByteArray): ByteArray {
            val KEY: ByteArray = Base64.getDecoder().decode("EBESExQVFhcYGRobHB0eHw==")
            val nonce = Base64.getDecoder().decode("a3Qtbm9uY2UtMDAx")
            val cipher = Cipher.getInstance(TRANS)
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(KEY, "AES"), GCMParameterSpec(96, nonce))
            return cipher.doFinal(ct)
        }
    }
    """
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": kt_src}))
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert result.meta.get("crypto_recipe_count") == 1
    assert meta["algo"] == "AES"
    assert meta["mode"] == "GCM"
    assert meta["padding"] == "NoPadding"
    assert meta["key_encoding"] == "base64"
    assert meta["key"] == "EBESExQVFhcYGRobHB0eHw=="
    assert meta["iv_derive"] == "fixed"
    assert meta["iv_value"] == "a3Qtbm9uY2UtMDAx"
    assert meta["iv_encoding"] == "base64"
    assert meta["gcm_tag_bits"] == 96
    numeric_name = kt_src.replace("GCMParameterSpec(96,", "GCMParameterSpec(_128,")
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/ConfigBox.kt": numeric_name}))
    assert result.meta.get("crypto_recipe") is None
    bound_name = numeric_name.replace("val nonce =", "val _128 = 9_6\n            val nonce =")
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/ConfigBox.kt": bound_name}))
    assert result.meta["crypto_recipe"]["gcm_tag_bits"] == 96
    inherited = kt_src.replace("class ConfigBox {", "class ConfigBox : Parent() {")
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": inherited}))
    assert result.meta.get("crypto_recipe") is None
    callback = kt_src.replace(
        "return cipher.doFinal(ct)", 'later({ cipher.updateAAD("fixture".toByteArray()) }); return cipher.doFinal(ct)',
    )
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": callback}))
    assert result.meta.get("crypto_recipe") is None
    alias = kt_src.replace("import java.util.Base64", "import example.Other as Base64")
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": alias}))
    assert result.meta.get("crypto_recipe") is None
    shadowed = kt_src.replace("fun open(ct: ByteArray)", "fun open(Cipher: CustomFactory, ct: ByteArray)")
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": shadowed}))
    assert result.meta.get("crypto_recipe") is None
    getter = kt_src.replace("class ConfigBox {", 'class ConfigBox { val TRANS: String get() = "fixture"')
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": getter}))
    assert result.meta.get("crypto_recipe") is None
    extension = kt_src.replace("fun open(", "fun Other.open(")
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": extension}))
    assert result.meta.get("crypto_recipe") is None
    factory = kt_src.replace(
        'Base64.getDecoder().decode("a3Qtbm9uY2UtMDAx")',
        "kotlin.byteArrayOf(107, 116, 45, 110, 111, 110, 99, 101, 45, 48, 48, 49)",
    )
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({
        "com/example/kt/ConfigBox.kt": factory,
        "com/example/kt/Ambiguous.kt": "package com.example.kt\nval kotlin = alternateFactory()",
    }))
    assert result.meta.get("crypto_recipe") is None
    overload = kt_src.replace(
        "class ConfigBox {",
        "class ConfigBox { fun <T> SecretKeySpec(bytes: T, name: String) = fixtureKey()",
    )
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": overload}))
    assert result.meta.get("crypto_recipe") is None
    mutable_lambda = kt_src.replace(
        'val cipher = Cipher.getInstance(TRANS)',
        'var cipher = Cipher.getInstance(TRANS)\n'
        '            val later = lazy { cipher = anotherCipher() }\n'
        '            cipher = Cipher.getInstance(TRANS)\n            later.value',
    )
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": mutable_lambda}))
    assert result.meta.get("crypto_recipe") is None
    delegated = kt_src.replace("class ConfigBox {", 'class ConfigBox { val TRANS by lazy { "fixture" }')
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": delegated}))
    assert result.meta.get("crypto_recipe") is None
    primary_property = kt_src.replace(
        "class ConfigBox {",
        'private val prelude: String = "fixture"\n    class ConfigBox(val TRANS: String) {',
    )
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": primary_property}))
    assert result.meta.get("crypto_recipe") is None
    long_header = kt_src.replace("val KEY", "val " + "KEY " * 1024 + "by fixture; val KEY", 1)
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"com/example/kt/ConfigBox.kt": long_header}))
    assert result.meta.get("crypto_recipe") is None


def test_rejected_java_members_spend_attempt_slots(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.analyzers import crypto_recipe

    names = [f"src/Source{i}.java" for i in range(8)]
    checked = []

    def reject(self, ctx, path, *, max_bytes):
        checked.append(path)
        return None, 0

    monkeypatch.setattr(crypto_recipe, "_MAX_FILES", 2)
    monkeypatch.setattr(CryptoRecipeAnalyzer, "_read_java_source", reject)
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files(dict.fromkeys(names, "synthetic")))
    assert checked == names[:2]
    assert not result.meta.get("crypto_recipe")


def test_java_members_do_not_consume_legacy_js_scan_slots(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.analyzers import crypto_recipe

    monkeypatch.setattr(crypto_recipe, "_MAX_FILES", 1)
    files = {"src/NoRecipe.java": "class NoRecipe {}", "assets/legacy.js": _SYNTHETIC_JS}
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files(files))
    assert result.meta["crypto_recipe"]["source"] == "assets/legacy.js"


def test_legacy_binary_keys_keep_first_equal_score() -> None:
    from fxapk.analyzers.crypto_recipe import _RecipeCandidate

    common = {"algo": "AES", "mode": "ECB", "padding": "Pkcs7", "iv_derive": "none", "key_encoding": "base64"}
    first = _RecipeCandidate(**common, source="assets/z.js", key="QUFBQUFBQUFBQUFBQUFBQQ==", key_bytes=b"A" * 16)
    second = _RecipeCandidate(**common, source="assets/a.js", key="QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=", key_bytes=b"B" * 32)
    assert CryptoRecipeAnalyzer._rank_and_dedup([first, second])[0] is first


@pytest.mark.parametrize("expression", [
    '"""abc\\$suffix""".toByteArray(Charsets.UTF_8)',
    '"""abc${suffix}""".toByteArray(Charsets.UTF_8)',
])
def test_kotlin_raw_interpolation_never_becomes_static_bytes(expression: str) -> None:
    kt = """
    import javax.crypto.Cipher
    import javax.crypto.spec.SecretKeySpec
    fun open(input: ByteArray, suffix: String): ByteArray {
        val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(EXPR, "AES"))
        return cipher.doFinal(input)
    }
    """.replace("EXPR", expression)
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/Example.kt": kt}))
    assert not result.meta.get("crypto_recipe")


@pytest.mark.parametrize("guard", ["", "if (flag)", "if (flag)\n            "])
def test_unbraced_assignment_is_not_a_dominating_recipe_binding(guard: str) -> None:
    java = """
    class Example {
        byte[] open(byte[] input, boolean flag) throws Exception {
            Cipher c;
            GUARD c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec("0123456789abcdef".getBytes("UTF-8"), "AES"));
            return c.doFinal(input);
        }
    }
    """.replace("GUARD", guard)
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/Example.java": _fixture_jca_imports(java)}))
    assert bool(result.meta.get("crypto_recipe")) == (not guard)
    if not guard:
        loop = java.replace(
            "c.init(Cipher.DECRYPT_MODE,", "again: while (flag) { c.init(Cipher.DECRYPT_MODE,",
        ).replace("return c.doFinal(input);", "c = newFactory(); } return c.doFinal(input);")
        result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/Example.java": _fixture_jca_imports(loop)}))
        assert result.meta.get("crypto_recipe") is None


@pytest.mark.parametrize("parameters, extracted", [("byte[] input", True), ("byte[] input, Other Holder", False)])
def test_qualified_java_constant_must_not_resolve_through_shadowed_type(
    parameters: str, extracted: bool,
) -> None:
    java = """
    class Holder {
        private static final String KEY = "0123456789abcdef";
        byte[] open(PARAMETERS) throws Exception {
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(Holder.KEY.getBytes("UTF-8"), "AES"));
            return c.doFinal(input);
        }
    }
    class Other { String KEY; }
    """.replace("PARAMETERS", parameters)
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/Holder.java": _fixture_jca_imports(java)}))
    assert bool(result.meta.get("crypto_recipe")) is extracted
    if extracted:
        field_shadow = java.replace("class Holder {", "class Holder { Other Holder;")
        result = CryptoRecipeAnalyzer().analyze(
            _ctx_with_files({"src/Holder.java": _fixture_jca_imports(field_shadow)})
        )
        assert result.meta.get("crypto_recipe") is None


def test_java_pattern_variable_cannot_resolve_to_class_constant() -> None:
    source = """
    class Example {
        static final String KEY = "0123456789abcdef";
        byte[] open(Object value, byte[] input) throws Exception {
            GUARD
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(KEY.getBytes("UTF-8"), "AES"));
            return c.doFinal(input);
        }
    }
    """
    guard = "if (!(value instanceof String KEY && !KEY.isEmpty())) return input;"
    declarator = 'String unused, KEY; observe(KEY = "abcdefghijklmnop");'
    analyzer = CryptoRecipeAnalyzer()
    for prefix, expected in (("", True), (guard, False), (declarator, False)):
        java = _fixture_jca_imports(source.replace("GUARD", prefix))
        result = analyzer.analyze(_ctx_with_files({"src/Example.java": java}))
        assert bool(result.meta.get("crypto_recipe")) is expected


def test_long_angle_run_cannot_escape_analyzer_resolution_budget() -> None:
    source = _fixture_jca_imports("""
        class Demo {
            static final String KEY = "0123456789abcdef";
            void run() throws Exception {
                ANGLES;
                String unused, KEY; consume(KEY = "abcdefghijklmnop");
                Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(KEY.getBytes("UTF-8"), "AES"));
            }
        }
    """.replace("ANGLES", ">" * 65_536))
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/Demo.java": source}))
    assert not result.meta.get("crypto_recipe")


def test_mutable_java_byte_array_field_is_not_a_recipe_literal() -> None:
    java = """
    class Example {
        private final byte[] key = new byte[]{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
        byte[] open(byte[] input) throws Exception {
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
            return c.doFinal(input);
        }
        void mutate() { key[0] = 9; }
    }
    """
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/Example.java": _fixture_jca_imports(java)}))
    assert not result.meta.get("crypto_recipe")


def test_gcm_alias_cannot_establish_an_independent_lifecycle() -> None:
    java = """
    class Example {
        byte[] open(byte[] input) throws Exception {
            Cipher original = Cipher.getInstance("AES/GCM/NoPadding");
            Cipher alias = original;
            alias.init(Cipher.DECRYPT_MODE,
                new SecretKeySpec("0123456789abcdef".getBytes("UTF-8"), "AES"),
                new GCMParameterSpec(128, "synthetic-iv".getBytes("UTF-8")));
            original.updateAAD("other alias".getBytes("UTF-8"));
            return alias.doFinal(input);
        }
    }
    """
    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/Example.java": _fixture_jca_imports(java)}))
    assert not result.meta.get("crypto_recipe")


def test_structured_jadx_sources_context_supported_without_subprocess(tmp_path: Path) -> None:
    """上下文已带内存 jadx_sources 映射时直接扫描，不依赖外部进程。"""
    java_src = """
    class Holder {
        byte[] f(byte[] ct) throws Exception {
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(2, new SecretKeySpec("0123456789abcdef".getBytes("UTF-8"), "AES"));
            return c.doFinal(ct);
        }
    }
    """
    from fxapk.core.jadx_sources import capture_sources, current_recipe_source_scope, read_verified_recipe_sources

    ctx = FakeContext()
    path = "com/example/Holder.java"
    source = _fixture_jca_imports(java_src)
    digest = hashlib.sha256(source.encode()).hexdigest()
    ctx.jadx_sources = {path: source}  # type: ignore[attr-defined]
    ctx.sample_sha256 = "a" * 64  # type: ignore[attr-defined]
    assert not CryptoRecipeAnalyzer().analyze(ctx).meta.get("crypto_recipe")
    cache, directory, index = tmp_path / "cache", tmp_path / "java", "c" * 64
    (cache / index).mkdir(parents=True)
    index_manifest = cache / index / "manifest.json"
    index_manifest.write_bytes(b"{}")
    (directory / path).parent.mkdir(parents=True)
    (directory / path).write_bytes(source.encode("utf-8"))
    receipt = capture_sources(cache, index, directory, coverage="complete", sample_sha256="a" * 64)
    assert read_verified_recipe_sources(cache, "a" * 64, "d" * 64, receipt) is None
    assert read_verified_recipe_sources(cache, "b" * 64, index, receipt) is None
    verified = read_verified_recipe_sources(cache, "a" * 64, index, receipt)
    assert verified is not None
    ctx.verified_jadx_recipe_sources = verified  # type: ignore[attr-defined]
    assert not CryptoRecipeAnalyzer().analyze(ctx).meta.get("crypto_recipe")
    ctx.verified_jadx_recipe_sources = (cache, index, receipt)  # type: ignore[attr-defined]
    assert not CryptoRecipeAnalyzer().analyze(ctx).meta.get("crypto_recipe")
    with current_recipe_source_scope(ctx, verified):
        result = CryptoRecipeAnalyzer().analyze(ctx)
    assert not CryptoRecipeAnalyzer().analyze(ctx).meta.get("crypto_recipe")
    index_manifest.write_bytes(b"{ } ")
    assert read_verified_recipe_sources(cache, "a" * 64, index, receipt) is None
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert meta["mode"] == "ECB"
    assert meta["key"] == "0123456789abcdef"
    assert meta["source_sha256"] == digest and isinstance(meta["source_call_offset"], int)
    assert meta["source_kind"] == "verified_jadx" and meta["decode_eligible"] is True
    assert result.leads[0].source_refs[0].source == "jadx"

    pytest.importorskip("cryptography")
    from fxapk.core.appcrypto import CryptoRecipe, decrypt_bytes

    recipe = CryptoRecipe.from_meta(meta)
    assert recipe is not None
    plaintext = b"fixture evidence"
    # Static legacy ciphertext fixture; this test does not encrypt with ECB.
    ciphertext = bytes.fromhex("69f535d1d3f2b7529ff715d21238d680377222e061a924c591cd9c27ea163ed4")
    assert decrypt_bytes(ciphertext, recipe) == plaintext
    manual = CryptoRecipe(key="0123456789abcdef", mode="ECB", iv_derive="none", payload_encoding="raw")
    assert decrypt_bytes(ciphertext, manual) == plaintext


def test_kotlin_abstract_instance_property_is_not_companion_constant() -> None:
    from fxapk.core.jadx_sources import VerifiedRecipeSources, current_recipe_source_scope

    source = """
    import javax.crypto.Cipher
    import javax.crypto.spec.SecretKeySpec
    import java.util.Base64
    abstract class Holder {
        abstract val TRANS: String
        companion object { const val TRANS = "AES/ECB/PKCS5Padding" }
        fun f(input: ByteArray): ByteArray {
            val c = Cipher.getInstance(TRANS)
            val key = Base64.getDecoder().decode("AQIDBAUGBwgJCgsMDQ4PEA==")
            c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
            return c.doFinal(input)
        }
    }
    """
    # Current JADX capture emits .java only. Exercise the Kotlin parser with
    # synthetic byte-attested input without changing that capture contract.
    ctx = _ctx_with_files({"Holder.kt": source})
    ctx.sample_sha256 = "a" * 64  # type: ignore[attr-defined]
    assert not CryptoRecipeAnalyzer().analyze(ctx).meta.get("crypto_recipe")
    verified = VerifiedRecipeSources(
        "a" * 64, "c" * 64, {"Holder.kt": source}, {"Holder.kt": hashlib.sha256(source.encode()).hexdigest()},
    )
    with current_recipe_source_scope(ctx, verified):
        assert not CryptoRecipeAnalyzer().analyze(ctx).meta.get("crypto_recipe")
    clean = source.replace("abstract class", "class").replace("abstract val TRANS: String", "")
    valid = VerifiedRecipeSources(
        "a" * 64, "c" * 64, {"Holder.kt": clean}, {"Holder.kt": hashlib.sha256(clean.encode()).hexdigest()},
    )
    with current_recipe_source_scope(ctx, valid):
        assert CryptoRecipeAnalyzer().analyze(ctx).meta["crypto_recipe"]["source_kind"] == "verified_jadx"
    late = clean.replace("class Holder {", "class Holder { lateinit var TRANS: String")
    late_sources = VerifiedRecipeSources(
        "a" * 64, "c" * 64, {"Holder.kt": late}, {"Holder.kt": hashlib.sha256(late.encode()).hexdigest()},
    )
    with current_recipe_source_scope(ctx, late_sources):
        assert not CryptoRecipeAnalyzer().analyze(ctx).meta.get("crypto_recipe")


def test_gcm_only_uses_aad_on_direct_receiver_before_finalization() -> None:
    source = """
    class Example {
        byte[] run(byte[] payload) throws Exception {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE,
                new SecretKeySpec("0123456789abcdef".getBytes("UTF-8"), "AES"),
                new GCMParameterSpec(128, "synthetic-iv".getBytes("UTF-8")));
            c.updateAAD("first".getBytes("UTF-8"));
            byte[] decoded = c.doFinal(payload);
            c.updateAAD("late".getBytes("UTF-8"));
            return decoded;
        }
    }
    """
    filename = "src/Example.java"
    analyzer = CryptoRecipeAnalyzer()
    verified = analyzer.analyze(_ctx_with_files({filename: source})).meta["crypto_recipe"]
    assert verified["aad"] == "first"
    deferred = source.replace("c.init(Cipher.DECRYPT_MODE,", "defer(() -> c.init(Cipher.DECRYPT_MODE,").replace(
        'new GCMParameterSpec(128, "synthetic-iv".getBytes("UTF-8")));',
        'new GCMParameterSpec(128, "synthetic-iv".getBytes("UTF-8"))));',
    )
    assert analyzer.analyze(_ctx_with_files({filename: deferred})).meta.get("crypto_recipe") is None
    for escape in ("use(c);", "Cipher alias = c; alias.updateAAD(payload);"):
        unproven = source.replace('c.updateAAD("first"', escape + '\n            c.updateAAD("first"')
        assert analyzer.analyze(_ctx_with_files({filename: unproven})).meta.get("crypto_recipe") is None


def test_java_refuses_unbound_jca_names_and_mutable_key_escape() -> None:
    source = """
    class Demo {
        byte[] run(byte[] payload) throws Exception {
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            byte[] key = "0123456789abcdef".getBytes("UTF-8");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
            return c.doFinal(payload);
        }
    }
    """
    filename = "src/Demo.java"
    def analyze(text: str):
        return CryptoRecipeAnalyzer().analyze(_BoundedJavaFixture(files={filename: text.encode("utf-8")}))
    assert analyze(_fixture_jca_imports(source)).meta.get("crypto_recipe") is not None
    charset_source = "import java.nio.charset.Charset;\n" + _fixture_jca_imports(source).replace(
        'getBytes("UTF-8")', 'getBytes(Charset.forName("UTF-8"))',
    )
    assert analyze(charset_source).meta.get("crypto_recipe") is not None
    assert analyze(charset_source.replace('forName("UTF-8")', 'forName(" UTF-8 ")')).meta.get("crypto_recipe") is None
    assert analyze(source).meta.get("crypto_recipe") is None
    method_shadow = source.replace("new SecretKeySpec(key", "SecretKeySpec(key").replace(
        "class Demo {",
        'class Demo { SecretKeySpec SecretKeySpec(byte[] bytes, String algorithm) {'
        ' return new SecretKeySpec("abcdefghijklmnop".getBytes(), algorithm); }',
    )
    assert analyze(_fixture_jca_imports(method_shadow)).meta.get("crypto_recipe") is None
    later_declarator = source.replace("class Demo {", "class Demo { Other first, Cipher;")
    assert analyze(_fixture_jca_imports(later_declarator)).meta.get("crypto_recipe") is None
    qualified = _fixture_jca_imports(source.replace("Cipher.getInstance", "javax.crypto.Cipher.getInstance"))
    assert analyze(qualified).meta.get("crypto_recipe") is None
    assert analyze("import other.*;\n" + qualified).meta.get("crypto_recipe") is None
    enum_receiver = _fixture_jca_imports(source.replace(
        "class Demo {", "enum Demo { Cipher;",
    ))
    assert analyze(enum_receiver).meta.get("crypto_recipe") is None
    for static_import in ("other.Factory.javax", "other.Factory.*"):
        assert analyze("import static " + static_import + ";\n" + qualified).meta.get("crypto_recipe") is None
        assert analyze("package demo; import static " + static_import + ";\n" + qualified).meta.get("crypto_recipe") is None
    overlong_assignment = source.replace('byte[] key = ', 'byte[] key' + ' ' * 16_384 + ' = ')
    assert analyze(_fixture_jca_imports(overlong_assignment)).meta.get("crypto_recipe") is None
    for possible_mutation in ("key[0] = 7;", "observe(key);"):
        mutated = source.replace("c.init(", possible_mutation + "\n            c.init(")
        assert analyze(_fixture_jca_imports(mutated)).meta.get("crypto_recipe") is None


@pytest.mark.parametrize(("field", "assignment"), [
    ("Cipher c;", "Cipher c ="),
    ("byte[] key;", "byte[] key ="),
])
def test_bare_java_field_assignment_does_not_prove_local_binding(field: str, assignment: str) -> None:
    source = """
    class Example {
        byte[] open(byte[] input) throws Exception {
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            byte[] key = "0123456789abcdef".getBytes("UTF-8");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
            return c.doFinal(input);
        }
    }
    """
    analyzer = CryptoRecipeAnalyzer()
    filename = "src/Example.java"
    assert analyzer.analyze(_ctx_with_files({filename: source})).meta.get("crypto_recipe")
    field_ref = field.removesuffix(";").split()[-1] + " ="
    altered = source.replace("class Example {", "class Example { " + field)
    for prefix in ("", "label: "):
        suspect = altered.replace(assignment, prefix + field_ref).replace("c.init(", "reschedule(); c.init(")
        assert analyzer.analyze(_ctx_with_files({filename: suspect})).meta.get("crypto_recipe") is None


def test_java_conservative_rejects_unmatched_names_shadowing_branches_and_bad_params() -> None:
    """保守边界：绝不猜未匹配 key/IV、不跨方法/分支推断、不接受非法参数/动态 AAD/Kotlin 插值。"""
    bad_java = """
    class NegativeCases {
        private static final String UNUSED_KEY = "0123456789abcdef";
        private static final String UNUSED_IV = "fedcba9876543210";

        void unmatchedNames(byte[] runtimeKey, byte[] runtimeIv) throws Exception {
            Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(runtimeKey, "AES"), new IvParameterSpec(runtimeIv));
        }

        void shadowedParam(String UNUSED_KEY) throws Exception {
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(UNUSED_KEY.getBytes("UTF-8"), "AES"));
        }

        void localProvider() {
            byte[] secretIv = "1122334455667788".getBytes();
        }

        void crossMethodLeak(byte[] secretIv) throws Exception {
            Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec("0123456789abcdef".getBytes(), "AES"), new IvParameterSpec(secretIv));
        }

        void branchAmbiguous(boolean flag) throws Exception {
            String k = "0123456789abcdef";
            if (flag) {
                k = "fedcba9876543210";
            }
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(k.getBytes("UTF-8"), "AES"));
        }

        void dynamicAad(byte[] header) throws Exception {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE,
                new SecretKeySpec("0123456789abcdef".getBytes("UTF-8"), "AES"),
                new GCMParameterSpec(128, "nonce1234567".getBytes("UTF-8")));
            c.updateAAD(header);
        }

        void invalidTransformsAndLengths() throws Exception {
            Cipher c1 = Cipher.getInstance("AES");
            c1.init(Cipher.DECRYPT_MODE, new SecretKeySpec("0123456789abcdef".getBytes(), "AES"));

            Cipher c2 = Cipher.getInstance("AES/CTR/NoPadding");
            c2.init(Cipher.DECRYPT_MODE, new SecretKeySpec("0123456789abcdef".getBytes(), "AES"),
                new IvParameterSpec("fedcba9876543210".getBytes()));

            Cipher c3 = Cipher.getInstance("AES/GCM/PKCS5Padding");
            c3.init(Cipher.DECRYPT_MODE, new SecretKeySpec("0123456789abcdef".getBytes(), "AES"),
                new GCMParameterSpec(128, "nonce1234567".getBytes()));

            Cipher c4 = Cipher.getInstance("AES/CBC/PKCS5Padding");
            c4.init(Cipher.DECRYPT_MODE, new SecretKeySpec("short_key_15byt".getBytes(), "AES"),
                new IvParameterSpec("fedcba9876543210".getBytes()));

            Cipher c5 = Cipher.getInstance("AES/CBC/PKCS5Padding");
            c5.init(Cipher.DECRYPT_MODE, new SecretKeySpec("0123456789abcdef".getBytes(), "AES"),
                new IvParameterSpec("short_iv_12b".getBytes()));

            Cipher c6 = Cipher.getInstance("AES/GCM/NoPadding");
            c6.init(Cipher.DECRYPT_MODE, new SecretKeySpec("0123456789abcdef".getBytes(), "AES"),
                new GCMParameterSpec(64, "nonce1234567".getBytes()));

            Cipher c7 = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c7.init(Cipher.WRAP_MODE, new SecretKeySpec("0123456789abcdef".getBytes(), "AES"));

            Cipher c8 = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c8.init(Cipher.DECRYPT_MODE,
                new SecretKeySpec(android.util.Base64.decode("MDEyMzQ1Njc4OWFiY2RlZg==", android.util.Base64.URL_SAFE), "AES"));
        }
    }
    """
    bad_kt = """
    fun interp(prefix: String) {
        val k = "${prefix}123456789012"
        val c = Cipher.getInstance("AES/ECB/PKCS5Padding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(k.toByteArray(), "AES"))
    }
    """
    result = CryptoRecipeAnalyzer().analyze(
        _ctx_with_files({"a/NegativeCases.java": bad_java, "a/Bad.kt": bad_kt})
    )
    assert "crypto_recipe" not in result.meta
    assert not result.leads
    assert not result.findings


def test_deterministic_dedup_ranking_and_cap_of_eight() -> None:
    """语义等价配方去重、文件顺序无关的确定性排序、且严格封顶至 8 条。"""
    import base64

    b64_same_key = base64.b64encode(b"key_dup_00000000").decode("ascii")
    # 构造 10 个不同 ECB 配方 + 1 个与第 0 个语义等价的 Base64 重复配方。
    files: dict[str, str] = {}
    for i in range(10):
        k = f"key_item_{i:07d}"
        files[f"pkg/C{i:02d}.java"] = f"""
        class C{i:02d} {{
            void f() throws Exception {{
                Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec("{k}".getBytes("UTF-8"), "AES"));
            }}
        }}
        """
    files["pkg/DupA.java"] = """
    class DupA {
        void f() throws Exception {
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec("key_dup_00000000".getBytes("UTF-8"), "AES"));
        }
    }
    """
    files["pkg/DupB.java"] = f"""
    import java.util.Base64;
    class DupB {{
        void f() throws Exception {{
            Cipher c = Cipher.getInstance("AES/ECB/PKCS7Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(Base64.getDecoder().decode("{b64_same_key}"), "AES"));
        }}
    }}
    """

    res_forward = CryptoRecipeAnalyzer().analyze(_ctx_with_files(files))
    res_reversed = CryptoRecipeAnalyzer().analyze(
        _ctx_with_files(dict(reversed(list(files.items()))))
    )
    meta_fwd = res_forward.meta["crypto_recipe"]
    meta_rev = res_reversed.meta["crypto_recipe"]
    assert res_forward.meta["crypto_recipe_count"] == 8
    assert len(meta_fwd["recipes"]) == 8
    assert meta_fwd == meta_rev

    # 单独验证 DupA 与 DupB 语义去重为 1 条。
    dup_res = CryptoRecipeAnalyzer().analyze(
        _ctx_with_files({"pkg/DupA.java": files["pkg/DupA.java"], "pkg/DupB.java": files["pkg/DupB.java"]})
    )
    assert dup_res.meta["crypto_recipe_count"] == 1
    assert len(dup_res.meta["crypto_recipe"]["recipes"]) == 1


def test_equivalent_source_survives_per_file_ranking(monkeypatch: pytest.MonkeyPatch) -> None:
    def method(i: int) -> str:
        return f"""
        void test{i}() throws Exception {{
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec("key_item_{i:07d}".getBytes("UTF-8"), "AES"));
        }}
        """

    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({
        "pkg/A.java": "class A {" + method(8) + "}",
        "pkg/Z.java": "class Z {" + "".join(method(i) for i in range(9)) + "}",
    }))
    meta = result.meta["crypto_recipe"]
    assert len(meta["recipes"]) == 8
    assert meta["recipes"][0]["source_attribution_incomplete"] is True

    from fxapk.config import decode

    expected_key = meta["recipes"][0]["key"]

    def fixture_decrypt(_ct, recipe, _timestamp):
        return b'{"fixture":"same observation"}' if recipe.key == expected_key else None

    monkeypatch.setattr(decode, "decrypt_bytes", fixture_decrypt)
    assert meta["recipes_reporting_truncated"] is True
    assert "recipes_truncated" not in meta
    readable = decode.decode_config_blob(b'{"url":"https://fixture.example/"}', recipes=meta)
    assert readable.decoded
    # Isolate provenance behavior using a synthetic explicitly permitted decoder input.
    fixture_row = {key: value for key, value in meta["recipes"][0].items()
                   if key not in {"source_kind", "source_sha256", "source_call_offset", "source_call_offset_unit"}}
    fixture_meta = {
        "recipes": [{**fixture_row, "payload_encoding": "raw",
                             "origin": "synthetic-fixture", "decode_eligible": True}],
    }
    # True decoder truncation still fails closed, independently of reporting truncation.
    rejected = decode.decode_config_blob(b"\xff" * 32, recipes={**fixture_meta, "recipes_truncated": True})
    assert not rejected.decoded and rejected.rejection_reason == "budget_exhausted"
    decoded = decode.decode_config_blob(b"\xff" * 32, recipes=fixture_meta)
    assert decoded.decoded
    ref = "meta.crypto_recipe.recipes[0]"
    assert decoded.transforms[0]["recipe_refs"] == [ref]
    assert decoded.transforms[0]["recipe_attribution"] == "non_unique"
    assert decoded.transforms[0]["source_attribution"] == "incomplete"


def test_legacy_js_top_recipe_retained_alongside_java_recipes() -> None:
    """JS 与 Java 同时命中时，顶层 meta['crypto_recipe'] 保持旧 JS 主配方，recipes 含全部配方。"""
    from fxapk.core.appcrypto import recipes_from_meta

    java_src = """
    class Net {
        void dec() throws Exception {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE,
                new SecretKeySpec("java_aes_key_123".getBytes("UTF-8"), "AES"),
                new GCMParameterSpec(128, "java_nonce12".getBytes("UTF-8")));
            c.doFinal(new byte[0]);
        }
    }
    """
    ctx = _ctx_with_files(
        {
            "sources/com/example/Net.java": java_src,
            "assets/apps/__UNI__X/www/app-service.js": _SYNTHETIC_JS,
        }
    )
    result = CryptoRecipeAnalyzer().analyze(ctx)
    meta = result.meta["crypto_recipe"]
    # 顶层严格保留旧 JS 配方。
    assert meta["algo"] == "AES"
    assert meta["mode"] == "CFB"
    assert meta["padding"] == "Pkcs7"
    assert meta["key"] == "0123456789abcdef0123456789abcdef"
    assert meta["iv_derive"] == "md5(key+ts)[:16]"
    assert meta["payload_encoding"] == "base64"
    assert result.meta["crypto_recipe_count"] == 2
    assert len(meta["recipes"]) == 2
    assert meta["recipes"][0]["origin"] == "cryptojs"
    assert meta["recipes"][1]["origin"] == "javax.crypto.Cipher"
    assert meta["recipes"][1]["mode"] == "GCM"
    assert meta["recipes"][1]["decode_eligible"] is True
    assert [recipe.origin for recipe in recipes_from_meta(meta)] == ["cryptojs", "javax.crypto.Cipher"]

    alternate_js = _SYNTHETIC_JS.replace("0123456789abcdef0123456789abcdef", "abcdef0123456789abcdef0123456789")
    secondary_path = "assets/PRIVATE_SECONDARY_MEMBER.js"
    result_two = CryptoRecipeAnalyzer().analyze(_ctx_with_files({
        "assets/first.js": _SYNTHETIC_JS, secondary_path: alternate_js,
    }))
    two = result_two.meta["crypto_recipe"]
    assert len(two["recipes"]) == 2 and two["recipes"][1]["decode_eligible"] is True
    assert [r.key for r in recipes_from_meta(two)] == [two["recipes"][0]["key"], two["recipes"][1]["key"]]
    public_evidence = [(ev.location, ev.snippet) for finding in result_two.findings for ev in finding.evidences]
    assert all(secondary_path not in location for location, _ in public_evidence)
    assert all(two["recipes"][1]["key"] not in snippet for _, snippet in public_evidence)


def test_lead_and_finding_evidence_preserve_locations_and_truncate_independently() -> None:
    analyzer = CryptoRecipeAnalyzer()
    rules = cr._Rules(snippet_max=2)
    js = cr._RecipeCandidate(source="entry", crypto_call_snippet="界面文本")
    java = cr._RecipeCandidate(
        origin="javax.crypto.Cipher", evidence_source="jadx", source="private", crypto_call_snippet="abcd"
    )
    ranked = [js, java]
    refs = [analyzer._build_lead(c, rules).source_refs[0] for c in ranked]
    finding = analyzer._build_finding_for_recipes(ranked, rules)
    assert [(e.source, e.location, e.snippet) for e in refs] == [
        ("js", "entry", "界面…"),
        ("jadx", "java-source:" + hashlib.sha256(b"private").hexdigest(), "ab…"),
    ]
    assert finding.evidences == refs
    assert analyzer._build_finding(js, rules).evidences == refs[:1]
    for ref, evidence in zip(refs, finding.evidences, strict=True):
        assert ref is not evidence and ref.locator is not evidence.locator


def test_java_recipe_redaction_and_confidence_boundaries(caplog: pytest.LogCaptureFixture) -> None:
    """Java/Kotlin 配方不将原始 key/IV/AAD 泄露到 Lead/Finding/日志/digest，且静态置信度受控。"""
    import json
    import logging

    from fxapk.core.models import Confidence, FINDING_KIND_INFERENCE
    from fxapk.report.digest import build_digest

    raw_key = "SUPER_SECRET_KEY_123456789012345"
    raw_iv = "SECRET_NONCE"
    raw_aad = "SECRET_AAD_HDR"
    raw_path = "PRIVATE_ARCHIVE_MEMBER_MARKER"
    filename = f"com/x/{raw_path}.java"
    java_src = f"""
    class SecretBox {{
        void dec() throws Exception {{
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE,
                new SecretKeySpec("{raw_key}".getBytes("UTF-8"), "AES"),
                new GCMParameterSpec(128, "{raw_iv}".getBytes("UTF-8")));
            c.updateAAD("{raw_aad}".getBytes("UTF-8"));
            c.doFinal(new byte[0]);
        }}
    }}
    """
    with caplog.at_level(logging.INFO, logger="fxapk.analyzers.crypto_recipe"):
        result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({filename: java_src}))
    assert result.meta["crypto_recipe"]["source"] == filename

    assert len(result.leads) == 1
    lead = result.leads[0]
    assert lead.category == LeadCategory.CRYPTO_RECIPE
    assert lead.confidence == Confidence.MEDIUM
    assert lead.advice == "待核"
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.confidence == Confidence.MEDIUM
    assert finding.kind == FINDING_KIND_INFERENCE

    non_meta_surface = "\n".join(
        [
            lead.value,
            lead.notes,
            lead.where_to_request or "",
            *lead.evidence_to_obtain,
            *(ev.snippet for ev in lead.source_refs),
            *(ev.location for ev in lead.source_refs),
            *(ev.location for ev in finding.evidences),
            finding.title,
            finding.description,
            finding.recommendation,
            *(ev.snippet for ev in finding.evidences),
            caplog.text,
        ]
    )
    for secret in (raw_key, raw_iv, raw_aad, raw_path):
        assert secret not in non_meta_surface

    digest = build_digest(
        {
            "meta": {"package_name": "com.x", **result.meta},
            "leads": [
                {
                    "category": lead.category.value,
                    "value": lead.value,
                    "advice": lead.advice,
                    "confidence": lead.confidence.value,
                    "notes": lead.notes,
                    "where_to_request": lead.where_to_request,
                    "evidence_to_obtain": lead.evidence_to_obtain,
                    "source_refs": [{"location": ev.location, "snippet": ev.snippet} for ev in lead.source_refs],
                }
            ],
        }
    )
    digest_blob = json.dumps(digest, ensure_ascii=False)
    for secret in (raw_key, raw_iv, raw_aad, raw_path):
        assert secret not in digest_blob
    assert "已脱敏" in digest["leads"][0]["value"]


def test_large_java_class_sliced_by_cipher_method_preserves_call_offset() -> None:
    """超过 128KiB 与 512 括号阈值的大 Java 类，按含 Cipher.init 方法切片后可准确提取配方并回映偏移。"""
    filler_methods = "\n".join(
        f'    public String helper{i}(int n) {{ String s = "pad{i}"; for (int k = 0; k < n; k++) {{ s = s + k; }} return s; }}'
        for i in range(600)
    )
    filler_consts = "\n".join(f'    private static final String UNUSED_{i} = "val_{i}";' for i in range(150))
    java_src = _fixture_jca_imports(
        "class GiantCipherBox {\n"
        '    private static final String AES_KEY = "0123456789abcdef";\n'
        '    private static final String AES_IV = "fedcba9876543210";\n'
        f"{filler_consts}\n"
        f"{filler_methods}\n"
        "    public byte[] decryptPayload(byte[] ct) throws Exception {\n"
        '        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");\n'
        '        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(AES_KEY.getBytes("UTF-8"), "AES"), '
        'new IvParameterSpec(AES_IV.getBytes("UTF-8")));\n'
        "        return c.doFinal(ct);\n"
        "    }\n"
        "}\n"
    )
    assert len(java_src.encode("utf-8")) > 64 * 1024
    assert sum(java_src.count(ch) for ch in "(){}[]") > 512
    assert java_src.count("=") > 128

    result = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/GiantCipherBox.java": java_src}))
    meta = result.meta.get("crypto_recipe")
    assert isinstance(meta, dict)
    assert meta["algo"] == "AES"
    assert meta["mode"] == "CBC"
    assert meta["key"] == "0123456789abcdef"
    assert meta["iv_value"] == "fedcba9876543210"
    offset = meta["source_call_offset"]
    assert isinstance(offset, int)
    assert java_src[offset : offset + 6] == "c.init"

    # 大类中的可变 byte[] 字段依然不可提升为静态配方常量。
    mutable_src = _fixture_jca_imports(
        "class GiantMutableBox {\n"
        "    private final byte[] key = new byte[]{0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};\n"
        f"{filler_methods}\n"
        "    public byte[] decryptPayload(byte[] ct) throws Exception {\n"
        '        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
        '        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));\n'
        "        return c.doFinal(ct);\n"
        "    }\n"
        "    void mutate() { key[0] = 7; }\n"
        "}\n"
    )
    res_mut = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/GiantMutableBox.java": mutable_src}))
    assert not res_mut.meta.get("crypto_recipe")

    # Kotlin 大文件：顶层 const val AES_KEY 被类内同名属性 val AES_KEY: String = loadKey() 遮蔽时必须拒收。
    kt_filler = "\n".join(f'    fun pad{i}(): Int {{ val v = {i}; return v }}' for i in range(160))
    kt_shadow = (
        "import javax.crypto.Cipher\n"
        "import javax.crypto.spec.SecretKeySpec\n"
        'const val AES_KEY = "0123456789abcdef"\n'
        "class Box {\n"
        "    val AES_KEY: String = loadKey()\n"
        f"{kt_filler}\n"
        "    fun dec(ct: ByteArray): ByteArray {\n"
        '        val c = Cipher.getInstance("AES/ECB/PKCS5Padding")\n'
        "        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(AES_KEY.toByteArray(Charsets.UTF_8), \"AES\"))\n"
        "        return c.doFinal(ct)\n"
        "    }\n"
        "}\n"
    )
    assert sum(kt_shadow.count(ch) for ch in "(){}[]") > 512
    res_kt_shadow = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/Box.kt": kt_shadow}))
    assert not res_kt_shadow.meta.get("crypto_recipe")

    # Java 大类：外层方法形参遮蔽同名外层静态常量时，方法内局部类方法不得脱离外层形参单独切片误绑。
    java_local_shadow = _fixture_jca_imports(
        "class OuterParamShadow {\n"
        '    private static final String AES_KEY = "0123456789abcdef";\n'
        f"{filler_methods}\n"
        "    void outer(String AES_KEY, byte[] ct) throws Exception {\n"
        "        class LocalBox {\n"
        "            byte[] dec(byte[] input) throws Exception {\n"
        '                Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
        '                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(AES_KEY.getBytes("UTF-8"), "AES"));\n'
        "                return c.doFinal(input);\n"
        "            }\n"
        "        }\n"
        "        new LocalBox().dec(ct);\n"
        "    }\n"
        "}\n"
    )
    res_local_shadow = CryptoRecipeAnalyzer().analyze(
        _ctx_with_files({"src/OuterParamShadow.java": java_local_shadow})
    )
    assert not res_local_shadow.meta.get("crypto_recipe")


def test_crypto_recipe_coverage_meta_keys_and_absence_on_clean_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """覆盖度 meta 遵循“缺失=无事件”，并在 list_failed/截断/超限/预算耗尽时显式写入。"""
    from fxapk.analyzers import crypto_recipe

    cov_keys = (
        "crypto_recipe_list_failed",
        "crypto_recipe_files_truncated",
        "crypto_recipe_read_failed",
        "crypto_recipe_content_truncated",
        "crypto_recipe_oversize_skipped",
        "crypto_recipe_budget_exhausted",
    )

    # 干净扫描不写任何覆盖缺口键。
    clean = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"assets/app.js": _SYNTHETIC_JS}))
    for k in cov_keys:
        assert k not in clean.meta

    # list_files 失败 → crypto_recipe_list_failed=True
    class _ListFailCtx(FakeContext):
        def list_files(self) -> list[str]:
            raise RuntimeError("list boom")

    r_list = CryptoRecipeAnalyzer().analyze(_ListFailCtx())
    assert r_list.meta.get("crypto_recipe_list_failed") is True

    # JS 单文件超 _MAX_SCAN_BYTES → crypto_recipe_content_truncated=1
    monkeypatch.setattr(crypto_recipe, "_MAX_SCAN_BYTES", 32)
    r_trunc = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"assets/big.js": "x" * 100}))
    assert r_trunc.meta.get("crypto_recipe_content_truncated") == 1

    # Java 单文件超 _MAX_JAVA_SOURCE_BYTES → crypto_recipe_oversize_skipped=1
    monkeypatch.setattr(crypto_recipe, "_MAX_JAVA_SOURCE_BYTES", 64)
    r_over = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/Big.java": "class Big { " + "x" * 128 + " }"}))
    assert r_over.meta.get("crypto_recipe_oversize_skipped") == 1

    # Java 总预算耗尽 → crypto_recipe_budget_exhausted=True
    monkeypatch.setattr(crypto_recipe, "_MAX_JAVA_SOURCE_BYTES", 1024)
    monkeypatch.setattr(crypto_recipe, "_MAX_JAVA_TOTAL_BYTES", 40)
    r_budget = CryptoRecipeAnalyzer().analyze(
        _ctx_with_files({"src/A.java": "class A { int a = 1; }", "src/B.java": "class B { int b = 2; }"})
    )
    assert r_budget.meta.get("crypto_recipe_budget_exhausted") is True

    # 文件数量截断 → crypto_recipe_files_truncated
    monkeypatch.setattr(crypto_recipe, "_MAX_FILES", 1)
    monkeypatch.setattr(crypto_recipe, "_MAX_JAVA_TOTAL_BYTES", 1024 * 1024)
    r_fcap = CryptoRecipeAnalyzer().analyze(
        _ctx_with_files({"assets/a.js": "var a=1;", "assets/b.js": "var b=2;", "assets/c.js": "var c=3;"})
    )
    assert r_fcap.meta.get("crypto_recipe_files_truncated") == 2

    # 大类超过 32 个含 Cipher.init 方法时，记录 crypto_recipe_content_truncated=1。
    monkeypatch.setattr(crypto_recipe, "_MAX_FILES", 100)
    monkeypatch.setattr(crypto_recipe, "_MAX_JAVA_SOURCE_BYTES", 1024 * 1024)
    many_methods = "\n".join(
        f'    void m{i}() throws Exception {{ Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); '
        f'c.init(Cipher.DECRYPT_MODE, new SecretKeySpec("0123456789abcdef".getBytes("UTF-8"), "AES")); }}'
        for i in range(40)
    )
    big_multi = _fixture_jca_imports(f"class ManyCipher {{\n{many_methods}\n}}\n")
    r_many = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/ManyCipher.java": big_multi}))
    assert r_many.meta.get("crypto_recipe_content_truncated") == 1

    # 跨行 import static 在切片路径下仍禁止绑定未限定 JCA 符号。
    multiline_static = (
        "import\n    static java.lang.Math.max;\n"
        "import javax.crypto.Cipher;\n"
        "import javax.crypto.spec.SecretKeySpec;\n"
        "class StaticGuard {\n"
        + "\n".join(f'    void pad{i}() {{ int x = {i}; }}' for i in range(150))
        + '\n    void dec() throws Exception { Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); '
        'c.init(Cipher.DECRYPT_MODE, new SecretKeySpec("0123456789abcdef".getBytes("UTF-8"), "AES")); }\n'
        "}\n"
    )
    r_static = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/StaticGuard.java": multiline_static}))
    assert not r_static.meta.get("crypto_recipe")

    # read_file_bounded 返回 decompression_budget 须计入 budget_exhausted（不得误计为 oversize_skipped）。
    class _BudgetRefusedCtx(FakeContext):
        def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
            del path, max_bytes
            return None, "decompression_budget"

    r_decomp = CryptoRecipeAnalyzer().analyze(
        _BudgetRefusedCtx(files={"src/Decomp.java": b"class Decomp {}"})
    )
    assert r_decomp.meta.get("crypto_recipe_budget_exhausted") is True
    assert "crypto_recipe_oversize_skipped" not in r_decomp.meta

    # 单类型超过 _MAX_GROUP_DECLS（256）条静态字符串常量时有界拒提并记录 content_truncated。
    many_consts = "\n".join(f'    private static final String C_{i} = "v{i}";' for i in range(270))
    big_const_table = _fixture_jca_imports(
        "class HugeConstTable {\n"
        f"{many_consts}\n"
        "    byte[] dec(byte[] ct) throws Exception {\n"
        '        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
        '        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(C_0.getBytes("UTF-8"), "AES"));\n'
        "        return c.doFinal(ct);\n"
        "    }\n"
        "}\n"
    )
    r_consts = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/HugeConstTable.java": big_const_table}))
    assert r_consts.meta.get("crypto_recipe_content_truncated") == 1
    assert not r_consts.meta.get("crypto_recipe")

    # 单行无分号 300 条畸形匹配须在按匹配计数上限立即熔断并记 content_truncated（不退化为二次回溯）。
    no_semi_line = " ".join(f"static final String a{i}=x" for i in range(300))
    hostile_no_semi = _fixture_jca_imports(
        "class NoSemiFlood {\n"
        f"    {no_semi_line}\n"
        "    void sep() {}\n"
        "    byte[] dec(byte[] ct) throws Exception {\n"
        '        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
        '        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(a0.getBytes("UTF-8"), "AES"));\n'
        "        return c.doFinal(ct);\n"
        "    }\n"
        "}\n"
    )
    r_no_semi = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/NoSemiFlood.java": hostile_no_semi}))
    assert r_no_semi.meta.get("crypto_recipe_content_truncated") == 1
    assert not r_no_semi.meta.get("crypto_recipe")

    # 32 个兄弟类各含 200 条常量须受文件级跨组共享预算约束，耗尽后记 content_truncated。
    sibling_classes = []
    for cls_i in range(32):
        decls = "\n".join(
            f'    private static final String K_{cls_i}_{j} = "0123456789abcdef";' for j in range(200)
        )
        sibling_classes.append(
            f"class Sibling{cls_i} {{\n"
            f"{decls}\n"
            "    byte[] dec(byte[] ct) throws Exception {\n"
            '        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
            f'        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(K_{cls_i}_0.getBytes("UTF-8"), "AES"));\n'
            "        return c.doFinal(ct);\n"
            "    }\n"
            "}\n"
        )
    multi_type_src = _fixture_jca_imports("".join(sibling_classes))
    assert 128 * 1024 < len(multi_type_src.encode("utf-8")) <= 1024 * 1024
    r_multi = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/MultiSiblings.java": multi_type_src}))
    assert r_multi.meta.get("crypto_recipe_content_truncated") == 1

    # 共享 import 头超过 16 KiB 时必须 fail-closed（不得丢弃尾部改绑 import 产出伪配方）。
    pad_imports = "\n".join(f"import com.pad.pkg{i}.Helper{i};" for i in range(600))
    assert len(pad_imports.encode("utf-8")) > 16 * 1024
    header_overflow_java = (
        "import javax.crypto.Cipher;\n"
        "import javax.crypto.spec.SecretKeySpec;\n"
        f"{pad_imports}\n"
        "import com.x.Cipher;\n"
        "class HeaderOverflow {\n"
        + "\n".join(f"    void pad{i}() {{ int v = {i}; }}" for i in range(160))
        + "\n    byte[] dec(byte[] ct) throws Exception {\n"
        '        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
        '        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec("0123456789abcdef".getBytes("UTF-8"), "AES"));\n'
        "        return c.doFinal(ct);\n"
        "    }\n"
        "}\n"
    )
    r_hdr_over = CryptoRecipeAnalyzer().analyze(
        _ctx_with_files({"src/HeaderOverflow.java": header_overflow_java})
    )
    assert r_hdr_over.meta.get("crypto_recipe_content_truncated") == 1
    assert not r_hdr_over.meta.get("crypto_recipe")

    # Kotlin 切片路径下 import\t 制表符改绑必须被完整收集并阻断误绑。
    kt_base_body = (
        "import javax.crypto.Cipher\n"
        "import javax.crypto.spec.SecretKeySpec\n"
        "import android.util.Base64\n"
        "__EXTRA_IMPORT__"
        "class TabImportBox {\n"
        + "\n".join(f"    fun pad{i}(): Int {{ val v = {i}; return v }}" for i in range(160))
        + "\n    fun dec(ct: ByteArray): ByteArray {\n"
        '        val c = Cipher.getInstance("AES/ECB/PKCS5Padding")\n'
        '        val k = Base64.decode("MDEyMzQ1Njc4OWFiY2RlZg==", Base64.DEFAULT)\n'
        '        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(k, "AES"))\n'
        "        return c.doFinal(ct)\n"
        "    }\n"
        "}\n"
    )
    kt_clean = kt_base_body.replace("__EXTRA_IMPORT__", "")
    kt_tab_rebind = kt_base_body.replace("__EXTRA_IMPORT__", "import\tcom.x.Cipher\n")
    assert sum(kt_clean.count(ch) for ch in "(){}[]") > 512
    assert CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/TabImportBox.kt": kt_clean})).meta.get("crypto_recipe")
    r_kt_tab = CryptoRecipeAnalyzer().analyze(_ctx_with_files({"src/TabImportBox.kt": kt_tab_rebind}))
    assert not r_kt_tab.meta.get("crypto_recipe")

"""crypto_recipe 分析器（C5a）：识别打包 JS 里的应用层加密信封 + 抽出解密配方。

为什么单独做一个分析器（不塞进 crypto.py / js_bundle.py）：
  - crypto.py 是弱算法/硬编码密钥的 Finding 检测，职责不同。
  - js_bundle.py 负责端点 + 硬编码密钥 Finding，把配方推断耦合进去会让两者都变脏。
  本分析器专做「从加密调用上下文反查出一整套解密配方」——产一条高价值调证线索
  （凭此可离线解密全部 {data,timestamp} 信封流量、还原资金流/冒充对象），并把结构化
  配方写进 meta["crypto_recipe"]，作为 C5a→C5b 的接线契约（pipeline 把 analyzer.meta
  并入 report.meta，merge 阶段据此自动解密抓到的流量）。

检测 4 类信号（全部数据化正则；具体值不硬编码进产品逻辑）：
  1. CryptoJS 存在性（CryptoJS / crypto-js / .enc.Utf8.parse / .AES.encrypt 等 token）。
  2. algo/mode/padding（从 AES.encrypt/decrypt 附近窗口抓 mode:X.mode.CFB / padding:X.pad.Pkcs7）。
  3. 硬编码 key（短变量 = 16/24/32 长 hex/可见字符常量，且出现在 enc.parse / AES.crypt 上下文；
     由 enc.Utf8.parse vs enc.Hex.parse 决定 key_encoding）。
  4. iv 推导式（MD5(...).toString().substring(0,16) + key 与 timestamp 的拼接 → md5(key+ts)[:16]；
     固定 iv 常量 → fixed；iv 同 key → same_as_key）。
  5. 信封字段（加/解密周围对象字面量键 data/timestamp/sign/nonce 共现）。

约束（与 js_bundle 一致）：
  - 只依赖 AnalysisContext 公开接口（list_files / read_file），禁止 import androguard。
  - 复用 js_bundle 的目标收集口径（assets/ 或 /www/ 下 .js/.html + index.android.bundle），
    单文件 <=8MB、文件数 <=3000，逐文件 try/except + logging，不静默 pass。
  - 规则可选经 load_rules("crypto_recipe") 覆盖/扩展，缺失走内置兜底。
  - 误报收敛：key 常量必须与 enc.parse/AES.crypt 上下文共现；confidence 标注；宁少勿乱。
  - 全程 type hints。
"""

from __future__ import annotations

import base64
import binascii
import contextvars
import hashlib
import logging
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from fxapk.analyzers._common import as_str_list as _as_str_list
from fxapk.analyzers._common import truncate as _short
from fxapk.core.models import (
    FINDING_KIND_INFERENCE,
    AnalyzerResult,
    Confidence,
    Evidence,
    Finding,
    Lead,
    LeadCategory,
    Severity,
)
from fxapk.core.registry import BaseAnalyzer, load_rules

if TYPE_CHECKING:
    from fxapk.core.jadx_sources import VerifiedRecipeSources
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

_RULES_NAME = "crypto_recipe"

# 文件数上限 3000。单文件**不再截断**：本分析器靠「加密调用 + 硬编码 key + iv 推导」跨全文
# 信号相关性聚合配方，三者在文件内可能相距很远，分块会切断相关性（调用在块 0、key 在块 2 →
# 漏配方），故整文件一次扫完（read_file 已把整文件载入内存，不增额外整文件读取峰值）。
_MAX_FILES = 3000
#: 单 JS/HTML 扫描字节上限：合法配置 bundle 远小于此；超此只扫前 _MAX_SCAN_BYTES（防巨型/炸弹文件把
#: utf-8 解码 + 全文正则打爆内存/CPU）。配置串通常在文件靠前的 crypto 调用附近，截断对合法样本近乎无损。
_MAX_SCAN_BYTES = 64 * 1024 * 1024
#: Java/Kotlin 源码单文件与总入站硬帽（超限直接跳过，绝不截断或做有损 UTF-8 解码）。
_MAX_JAVA_SOURCE_BYTES = 1 * 1024 * 1024
_MAX_JAVA_TOTAL_BYTES = 16 * 1024 * 1024
_MAX_JADX_RAW_KEYS = _MAX_FILES * 4
_MAX_HEADER_SCAN_CHARS = 4096
_DEFAULT_SNIPPET_MAX = 200
# Java/Kotlin 单文件全文直跑阈值与大类按方法切片硬帽。
_WHOLE_FILE_MAX_BYTES = 128 * 1024
_WHOLE_FILE_MAX_DELIMS = 512
_WHOLE_FILE_MAX_ASSIGNS = 128
_WHOLE_FILE_MAX_CALLS = 64
_MAX_METHOD_SLICES = 32
_MAX_SLICE_CONSTANTS = 32
_MAX_GROUP_DECLS = 256
_MAX_SLICE_HEADER_CHARS = 16 * 1024

_ACTIVE_COVERAGE: contextvars.ContextVar[dict[str, int] | None] = contextvars.ContextVar(
    "_crypto_recipe_active_coverage", default=None
)


def _bump_cov(key: str, delta: int = 1) -> None:
    """累加当前 analyze() 作用域的覆盖度事件计数（外部单测直调辅助方法时为空操作）。"""
    cov = _ACTIVE_COVERAGE.get()
    if cov is not None and delta > 0:
        cov[key] = cov.get(key, 0) + delta

_RN_BUNDLE_NAME = "index.android.bundle"

# 聚合后保留的配方上限（与 config.models.HARD_MAX_RECIPES / appcrypto._MAX_RECIPES 一致）。
_MAX_RECIPES = 8

# Java/Kotlin 常量解析最大引用深度（防循环赋值/深链消耗）。
_MAX_RESOLVE_DEPTH = 4

# Finding id（稳定，供报告/测试引用）。
FINDING_RECIPE = "CRYPTO-RECIPE-AES"

_VALID_AES_KEY_LENGTHS: frozenset[int] = frozenset({16, 24, 32})
_VALID_GCM_TAG_BITS: frozenset[int] = frozenset({96, 104, 112, 120, 128})
_JAVA_AES_MODES: frozenset[str] = frozenset({"ECB", "CBC", "GCM"})
_JAVA_NON_GCM_PADDINGS: dict[str, str] = {
    "pkcs5padding": "PKCS5Padding",
    "pkcs7padding": "PKCS7Padding",
    "nopadding": "NoPadding",
}
_JAVA_VALID_OPMODES: frozenset[str] = frozenset(
    {
        "1",
        "2",
        "Cipher.ENCRYPT_MODE",
        "Cipher.DECRYPT_MODE",
        "javax.crypto.Cipher.ENCRYPT_MODE",
        "javax.crypto.Cipher.DECRYPT_MODE",
    }
)
_JAVA_CHARSETS: dict[str, str] = {
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "us-ascii": "ascii",
    "ascii": "ascii",
    "iso-8859-1": "latin-1",
    "iso8859_1": "latin-1",
    "latin1": "latin-1",
}
_JAVA_CHARSET_CONSTANTS: dict[str, str] = {
    "StandardCharsets.UTF_8": "utf-8",
    "java.nio.charset.StandardCharsets.UTF_8": "utf-8",
    "StandardCharsets.US_ASCII": "ascii",
    "java.nio.charset.StandardCharsets.US_ASCII": "ascii",
    "StandardCharsets.ISO_8859_1": "latin-1",
    "java.nio.charset.StandardCharsets.ISO_8859_1": "latin-1",
    "Charsets.UTF_8": "utf-8",
    "kotlin.text.Charsets.UTF_8": "utf-8",
    "Charsets.US_ASCII": "ascii",
    "kotlin.text.Charsets.US_ASCII": "ascii",
    "Charsets.ISO_8859_1": "latin-1",
    "kotlin.text.Charsets.ISO_8859_1": "latin-1",
}
_ANDROID_BASE64_STD_FLAGS: frozenset[str] = frozenset(
    {
        "0",
        "2",
        "Base64.DEFAULT",
        "Base64.NO_WRAP",
        "android.util.Base64.DEFAULT",
        "android.util.Base64.NO_WRAP",
    }
)
_JAVA_TYPE_HEADER_RE = re.compile(r"(?<!\.)\b(?:class|interface|enum|record|object)\b")
_JAVA_CONTROL_HEADER_RE = re.compile(
    r"(?:^|[;{}])\s*(?:try|catch|finally|if|else|for|while|do|switch|synchronized|when)\b|->"
)
_JAVA_CIPHER_GET_INSTANCE_RE = re.compile(
    r"(?<![.\w$])(?P<fqn>javax\s*\.\s*crypto\s*\.\s*)?Cipher\s*\.\s*getInstance\s*\("
)
_JAVA_LHS_ASSIGN_RE = re.compile(
    r"(?:^|[;{}])[^;{}]*?(?<![.\w$])(?P<var>[A-Za-z_$][\w$]*)"
    r"(?:\s*:\s*[A-Za-z0-9_$.<>?\[\]]+)?\s*=\s*$"
)
_JAVA_SECRET_KEY_SPEC_RE = re.compile(
    r"^(?P<new>new\s+)?(?P<fqn>javax\s*\.\s*crypto\s*\.\s*spec\s*\.\s*)?SecretKeySpec\s*\("
)
_JAVA_IV_SPEC_RE = re.compile(
    r"^(?P<new>new\s+)?(?P<fqn>javax\s*\.\s*crypto\s*\.\s*spec\s*\.\s*)?IvParameterSpec\s*\("
)
_JAVA_GCM_SPEC_RE = re.compile(
    r"^(?P<new>new\s+)?(?P<fqn>javax\s*\.\s*crypto\s*\.\s*spec\s*\.\s*)?GCMParameterSpec\s*\("
)
_JAVA_BYTE_ARRAY_NEW_RE = re.compile(r"^new\s+byte\s*\[\s*\]\s*\{")
_ANDROID_BASE64_DECODE_RE = re.compile(
    r"^(?P<fqn>android\s*\.\s*util\s*\.\s*)?Base64\s*\.\s*decode\s*\("
)
_JAVA_BASE64_DECODE_RE = re.compile(
    r"^(?P<fqn>java\s*\.\s*util\s*\.\s*)?Base64\s*\.\s*getDecoder\s*\(\s*\)\s*\.\s*decode\s*\("
)
_JAVA_CHARSET_FOR_NAME_RE = re.compile(
    r"^(?P<fqn>java\s*\.\s*nio\s*\.\s*charset\s*\.\s*)?Charset\s*\.\s*forName\s*\("
)
_IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*$")
_INT_LITERAL_RE = re.compile(
    r"(?:(?P<sign>[+-])\s*)?(?:0[xX](?P<hex>[0-9a-fA-F](?:[0-9a-fA-F_]*[0-9a-fA-F])?)"
    r"|(?P<dec>[0-9](?:[0-9_]*[0-9])?))"
)
_KOTLIN_INTERP_RE = re.compile(r"(?<!\\)\$(?:[A-Za-z_\{])")

# ---------------------------------------------------------------------------
# 内置兜底（规则缺失时用）
# ---------------------------------------------------------------------------

_FALLBACK_CRYPTOJS_TOKENS: tuple[str, ...] = (
    "CryptoJS",
    "crypto-js",
    ".enc.Utf8.parse",
    ".enc.Hex.parse",
    ".AES.encrypt",
    ".AES.decrypt",
    ".DES.encrypt",
    ".DES.decrypt",
    "TripleDES",
    ".mode.CFB",
    ".mode.CBC",
    ".mode.ECB",
    ".pad.Pkcs7",
)
_FALLBACK_MODE_ALIASES: tuple[str, ...] = ("CFB", "CBC", "ECB", "CTR", "OFB")
_FALLBACK_PADDING_ALIASES: tuple[str, ...] = (
    "Pkcs7",
    "NoPadding",
    "Iso97971",
    "ZeroPadding",
    "AnsiX923",
    "Iso10126",
)
_FALLBACK_ENVELOPE_FIELDS: tuple[str, ...] = ("data", "timestamp", "sign", "nonce")

# ---------------------------------------------------------------------------
# 正则（数据化检测；具体值不硬编码）
# ---------------------------------------------------------------------------

# CryptoJS AES/DES enc/dec 调用：捕获算法名（AES/DES/TripleDES）+ encrypt|decrypt。
_CRYPTO_CALL_RE = re.compile(
    r"\b(?:CryptoJS\s*\.\s*)?(?P<algo>AES|TripleDES|DES)\s*\.\s*(?P<op>encrypt|decrypt)\s*\(",
    re.IGNORECASE,
)

# mode:X.mode.<NAME>（窗口内）。
_MODE_RE = re.compile(r"mode\s*:\s*\w+\s*\.\s*mode\s*\.\s*(?P<mode>\w+)", re.IGNORECASE)
# padding:X.pad.<NAME>（窗口内）。
_PADDING_RE = re.compile(r"padding\s*:\s*\w+\s*\.\s*pad\s*\.\s*(?P<pad>\w+)", re.IGNORECASE)

# 硬编码 key 常量：变量名(1..32) = "16..64 长可见字符常量"。
# 变量名放宽到 32 字符以覆盖未/半混淆 bundle（myKey/secretKey/encryptKey…）；
# 误报由 `_key_var_in_context` 两段式上下文确认收敛（必须出现在 enc.parse/AES.crypt 实参）。
_KEY_CONST_RE = re.compile(
    r"""(?P<var>\b[A-Za-z_$][\w$]{0,31})\s*=\s*["'](?P<val>[0-9a-zA-Z+/=]{16,64})["']"""
)

# enc.Utf8.parse(<var>) / enc.Hex.parse(<var>)：捕获编码 + 变量名。
_ENC_PARSE_RE = re.compile(
    r"""\.\s*enc\s*\.\s*(?P<enc>Utf8|Hex)\s*\.\s*parse\s*\(\s*(?P<var>\w+)\s*\)""",
    re.IGNORECASE,
)

# iv 推导：MD5(...).toString().substring(0,16) 形态（CryptoJS 常见 hex[:16] 写法）。
_IV_MD5_SUBSTR_RE = re.compile(
    r"""MD5\s*\([^()]*\)\s*\.\s*toString\s*\(\s*\)\s*\.\s*substr(?:ing)?\s*\(\s*0\s*,\s*16\s*\)""",
    re.IGNORECASE,
)

# iv 同 key：iv 实参与 key 用同一变量经同一 enc.parse 包裹（{iv:enc.X.parse(<keyvar>) …}）。
# 由 _find_iv_derive 用 key 变量名动态构造，无需独立常量正则。

# 固定 iv 常量：iv:enc.X.parse("<16..64 可见字符常量>")（直接字面量，非变量）。
_IV_FIXED_LITERAL_RE = re.compile(
    r"""iv\s*:\s*\w+\s*\.\s*enc\s*\.\s*(?P<enc>Utf8|Hex)\s*\.\s*parse\s*\(\s*["'](?P<val>[0-9a-zA-Z+/=]{8,64})["']\s*\)""",
    re.IGNORECASE,
)

# 信封对象字面量：含 timestamp/data/sign/nonce 任一键的 {...}（无嵌套）。
_ENVELOPE_OBJ_RE = re.compile(
    r"""\{[^{}]*\b(?:timestamp|data|sign|nonce)\b[^{}]*\}""",
    re.IGNORECASE,
)
_OBJ_KEY_RE = re.compile(r"""["']?\b(?P<key>timestamp|data|sign|nonce)\b["']?\s*:""", re.IGNORECASE)

# AES/DES 调用附近窗口（字符）。
_CALL_WINDOW = 400


# ---------------------------------------------------------------------------
# 规则模型
# ---------------------------------------------------------------------------


@dataclass
class _Rules:
    cryptojs_tokens: tuple[str, ...] = ()
    mode_aliases: tuple[str, ...] = ()
    padding_aliases: tuple[str, ...] = ()
    envelope_fields: tuple[str, ...] = ()
    snippet_max: int = _DEFAULT_SNIPPET_MAX


@dataclass
class _RecipeCandidate:
    """单文件/单调用点聚合出的配方候选。"""

    algo: str = ""
    mode: str = ""
    padding: str = ""
    key: str = ""
    key_encoding: str = ""  # utf8|hex|base64
    iv_derive: str = ""  # md5(key+ts)[:16]|fixed|same_as_key|none|unknown
    iv_value: str | None = None
    iv_encoding: str | None = None  # None|utf8|hex|base64
    gcm_tag_bits: int = 128
    aad: str | None = None
    payload_encoding: str = "base64"
    origin: str = "cryptojs"  # cryptojs|javax.crypto.Cipher
    evidence_source: str = "js"  # js|java|kotlin|jadx
    source_digest: str | None = None
    equivalent_sources: set[str] = field(default_factory=set)
    envelope_fields: list[str] = field(default_factory=list)
    source: str = ""
    crypto_call_snippet: str = ""
    call_offset: int = 0
    opmode: str = ""
    key_bytes: bytes = b""
    iv_bytes: bytes = b""

    def is_usable(self) -> bool:
        """至少要有算法 + key（否则无法据此解密，不产配方）。"""
        return bool(self.algo and self.key)


class CryptoRecipeAnalyzer(BaseAnalyzer):
    """从打包 JS 及已有 Java/Kotlin 源码静态提取应用层加密配方（算法/key/iv/信封字段）。"""

    name: str = "crypto_recipe"
    meta_key_categories = {
        'crypto_recipe': 'signal',
        'crypto_recipe_budget_exhausted': 'coverage',
        'crypto_recipe_content_truncated': 'coverage',
        'crypto_recipe_count': 'record',
        'crypto_recipe_files_scanned': 'coverage',
        'crypto_recipe_files_truncated': 'coverage',
        'crypto_recipe_list_failed': 'coverage',
        'crypto_recipe_oversize_skipped': 'coverage',
        'crypto_recipe_read_failed': 'coverage',
    }
    meta_keys = frozenset(meta_key_categories)
    requires: list[str] = []  # 纯静态，永远可用

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        from fxapk.core.jadx_sources import current_recipe_sources

        cov: dict[str, int] = {
            "list_failed": 0,
            "files_truncated": 0,
            "read_failed": 0,
            "content_truncated": 0,
            "oversize_skipped": 0,
            "budget_exhausted": 0,
        }
        cov_token = _ACTIVE_COVERAGE.set(cov)
        try:
            verified_jadx = current_recipe_sources(ctx)
            rules = self._load_rules()

            try:
                all_files = [p for p in ctx.list_files() if isinstance(p, str)]
            except Exception:  # noqa: BLE001 — list_files 失败不应炸掉 analyze
                logger.exception("[%s] 读取 list_files 失败", self.name)
                cov["list_failed"] = 1
                all_files = []

            targets = self._collect_targets(all_files)

            candidates: list[_RecipeCandidate] = []
            scanned = 0
            js_scanned = 0
            java_bytes_used = 0
            java_attempts = 0
            scanned_paths: set[str] = set()
            for path in targets:
                if self._is_js_target(path):
                    if js_scanned >= _MAX_FILES:
                        cov["files_truncated"] += 1
                        continue
                    text = self._read_text(ctx, path)
                    if text is None:
                        continue
                    scanned += 1
                    js_scanned += 1
                    scanned_paths.add(path)
                    try:
                        cand = self._scan_file(text, path, rules)
                    except Exception:  # noqa: BLE001 — 单文件失败不影响其余
                        logger.exception("[%s] 扫描 JS 文件失败，跳过：%s", self.name, path)
                        continue
                    if cand is not None and cand.is_usable():
                        candidates.append(cand)
                elif self._is_java_kotlin_target(path):
                    if java_attempts >= _MAX_FILES:
                        cov["files_truncated"] += 1
                        continue  # Preserve legacy JS selection; cap rejected Java inputs separately.
                    java_attempts += 1
                    remaining_java = _MAX_JAVA_TOTAL_BYTES - java_bytes_used
                    if remaining_java <= 0:
                        cov["budget_exhausted"] = 1
                        continue
                    text, byte_len = self._read_java_source(
                        ctx, path, max_bytes=min(_MAX_JAVA_SOURCE_BYTES, remaining_java)
                    )
                    java_bytes_used += byte_len
                    if text is None:
                        continue
                    scanned += 1
                    scanned_paths.add(path)
                    try:
                        found = self._scan_java_kotlin(text, path, rules)
                        if found:
                            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
                            for candidate in found:
                                candidate.source_digest = digest
                    except Exception:  # noqa: BLE001 — 单文件失败不影响其余
                        logger.warning("[%s] 扫描 Java/Kotlin 文件失败，跳过：%s", self.name, _java_source_label(path))
                        continue
                    candidates.extend(c for c in found if c.is_usable())

            # 可选：读取上下文中已有的有界 JADX 源码映射（纯内存，不拉起外部反编译进程，绝不截断或有损解码）。
            for src_path, src_text, byte_len in self._iter_structured_jadx_sources(
                ctx,
                verified_jadx,
                set(),  # Verified JADX files and APK member paths are separate namespaces.
                remaining_files=max(0, _MAX_FILES - java_attempts),
                remaining_bytes=max(0, _MAX_JAVA_TOTAL_BYTES - java_bytes_used),
            ):
                java_bytes_used += byte_len
                scanned += 1
                scanned_paths.add(src_path)
                try:
                    found = self._scan_java_kotlin(src_text, src_path, rules, evidence_source="jadx")
                    if verified_jadx is not None:
                        for candidate in found:
                            candidate.source_digest = verified_jadx.file_hashes[src_path]
                except Exception:  # noqa: BLE001 — 单文件失败不影响其余
                    logger.warning("[%s] 扫描结构化 JADX 源码失败，跳过：%s", self.name, _java_source_label(src_path))
                    continue
                candidates.extend(c for c in found if c.is_usable())
        finally:
            _ACTIVE_COVERAGE.reset(cov_token)

        ranked = self._rank_and_dedup(candidates)

        if ranked:
            top = ranked[0]
            for cand in ranked:
                if cand.origin != "cryptojs" or cand is top:
                    result.leads.append(self._build_lead(cand, rules))
            result.findings.append(self._build_finding_for_recipes(ranked, rules))
            recipe_dicts = [self._to_meta(cand) for cand in ranked]
            for candidate, record in zip(ranked, recipe_dicts, strict=True):
                origins = _candidate_origins(candidate)
                if len(origins) > 1:
                    record["source_attribution_incomplete"] = True
            top_meta = dict(recipe_dicts[0])
            top_meta["recipes"] = recipe_dicts
            retained_ids = {_candidate_dedup_key(candidate) for candidate in ranked}
            if any(_candidate_dedup_key(candidate) not in retained_ids for candidate in candidates):
                top_meta["recipes_reporting_truncated"] = True
            result.meta["crypto_recipe"] = top_meta
            result.meta["crypto_recipe_count"] = len(recipe_dicts)
            logger.info(
                "[%s] 提取到 %d 条加密配方（主配方：%s-%s/%s key(%s,%dB) iv=%s 来源=%s）",
                self.name,
                len(recipe_dicts),
                top.algo,
                top.mode or "?",
                top.padding or "?",
                top.key_encoding or "?",
                len(top.key_bytes) if top.key_bytes else len(top.key),
                top.iv_derive or "?",
                top.source if top.origin == "cryptojs" else _java_source_label(top.source),
            )
        else:
            logger.info("[%s] 扫描 %d 文件，未发现应用层加密配方", self.name, scanned)

        result.meta["crypto_recipe_files_scanned"] = scanned
        # 覆盖度协议「缺失 = 无事件」：仅当实际发生覆盖缺口时以显式静态字面量键写入。
        if cov["list_failed"]:
            result.meta["crypto_recipe_list_failed"] = True
        if cov["files_truncated"] > 0:
            result.meta["crypto_recipe_files_truncated"] = cov["files_truncated"]
        if cov["read_failed"] > 0:
            result.meta["crypto_recipe_read_failed"] = cov["read_failed"]
        if cov["content_truncated"] > 0:
            result.meta["crypto_recipe_content_truncated"] = cov["content_truncated"]
        if cov["oversize_skipped"] > 0:
            result.meta["crypto_recipe_oversize_skipped"] = cov["oversize_skipped"]
        if cov["budget_exhausted"]:
            result.meta["crypto_recipe_budget_exhausted"] = True
        return result

    # ------------------------------------------------------------------
    # 目标文件收集（JS 复用 js_bundle 口径 + 已有 Java/Kotlin 源码）
    # ------------------------------------------------------------------

    def _collect_targets(self, files: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for path in files:
            if path in seen:
                continue
            if self._is_target(path):
                seen.add(path)
                out.append(path)
        return out

    @staticmethod
    def _is_js_target(path: str) -> bool:
        low = path.replace("\\", "/").lower()
        base = posixpath.basename(low)
        if base == _RN_BUNDLE_NAME:
            return True
        in_scope = low.startswith("assets/") or "/www/" in low
        if not in_scope:
            return False
        return low.endswith(".js") or low.endswith(".html") or low.endswith(".htm")

    @staticmethod
    def _is_java_kotlin_target(path: str) -> bool:
        low = path.replace("\\", "/").lower()
        return low.endswith(".java") or low.endswith(".kt")

    @staticmethod
    def _is_target(path: str) -> bool:
        return (
            CryptoRecipeAnalyzer._is_js_target(path)
            or CryptoRecipeAnalyzer._is_java_kotlin_target(path)
        )

    def _iter_structured_jadx_sources(
        self,
        ctx: "AnalysisContext",
        verified_jadx: "VerifiedRecipeSources | None",
        already_scanned: set[str],
        *,
        remaining_files: int,
        remaining_bytes: int,
    ) -> Iterator[tuple[str, str, int]]:
        """有界惰性读取 ctx.jadx_sources 中的 .java/.kt 源码（严格 UTF-8、不截断、不认非 JADX 键）。"""
        from fxapk.core.jadx_sources import VerifiedRecipeSources

        if not isinstance(verified_jadx, VerifiedRecipeSources) or verified_jadx.sample_sha256 != getattr(ctx, "sample_sha256", None):
            return
        mapping = verified_jadx.sources
        file_hashes = verified_jadx.file_hashes
        raw_keys: list[str] = []
        inspected = 0
        for key in mapping.keys():
            if inspected >= _MAX_JADX_RAW_KEYS:
                logger.warning(
                    "[%s] jadx_sources 条目数超过上限 %d，截断检视",
                    self.name,
                    _MAX_JADX_RAW_KEYS,
                )
                _bump_cov("files_truncated", max(1, len(mapping) - inspected))
                break
            inspected += 1
            if (
                isinstance(key, str)
                and key
                and len(key) <= 1024
                and key not in already_scanned
                and key in file_hashes
                and self._is_java_kotlin_target(key)
            ):
                raw_keys.append(key)
        raw_keys.sort()

        if not raw_keys:
            return
        if remaining_files <= 0:
            _bump_cov("files_truncated", len(raw_keys))
            return
        if remaining_bytes <= 0:
            _bump_cov("budget_exhausted")
            return

        yielded = 0
        bytes_left = remaining_bytes
        for idx, path in enumerate(raw_keys):
            if yielded >= remaining_files:
                _bump_cov("files_truncated", len(raw_keys) - idx)
                break
            if bytes_left <= 0:
                _bump_cov("budget_exhausted")
                break
            raw = mapping.get(path)
            if isinstance(raw, str):
                if not raw:
                    continue
                if "\x00" in raw:
                    _bump_cov("read_failed")
                    continue
                if len(raw) > _MAX_JAVA_SOURCE_BYTES:
                    _bump_cov("oversize_skipped")
                    continue
                try:
                    encoded = raw.encode("utf-8", errors="strict")
                except UnicodeEncodeError:
                    logger.debug("[%s] Skipping JADX source with invalid Unicode", self.name)
                    _bump_cov("read_failed")
                    continue
                byte_len = len(encoded)
                if byte_len > _MAX_JAVA_SOURCE_BYTES:
                    _bump_cov("oversize_skipped")
                    continue
                if byte_len > bytes_left:
                    _bump_cov("budget_exhausted")
                    continue
                bytes_left -= byte_len
                text = raw
                source_bytes: object = encoded
            elif isinstance(raw, (bytes, bytearray)):
                if len(raw) > _MAX_JAVA_SOURCE_BYTES:
                    _bump_cov("oversize_skipped")
                    continue
                if len(raw) > bytes_left:
                    _bump_cov("budget_exhausted")
                    continue
                text, byte_len = self._decode_java_source_strict(
                    raw, path, max_bytes=min(_MAX_JAVA_SOURCE_BYTES, bytes_left)
                )
                bytes_left -= byte_len
                if text is None:
                    continue
                source_bytes = raw
            else:
                _bump_cov("read_failed")
                continue
            expected = file_hashes[path]
            if (
                not isinstance(source_bytes, (bytes, bytearray))
                or not isinstance(expected, str)
                or hashlib.sha256(source_bytes).hexdigest() != expected
            ):
                _bump_cov("read_failed")
                continue
            yielded += 1
            yield (path, text, byte_len)

    def _read_java_source(
        self, ctx: "AnalysisContext", path: str, *, max_bytes: int
    ) -> tuple[str | None, int]:
        """有界读取 APK 内 Java/Kotlin 源码：解码前先验大小，超限或非严格 UTF-8 直接跳过，绝不截断。"""
        if max_bytes <= 0:
            return None, 0
        declared_fn = getattr(ctx, "declared_size", None)
        if callable(declared_fn):
            try:
                decl = declared_fn(path)
            except Exception:  # noqa: BLE001 — declared_size 异常退回读后判长
                decl = None
            if isinstance(decl, int) and not isinstance(decl, bool):
                if decl <= 0:
                    return None, 0
                if decl > max_bytes:
                    logger.warning(
                        "[%s] Java/Kotlin 源码声明大小 %d 字节超上限 %d，跳过：%s",
                        self.name,
                        decl,
                        max_bytes,
                        _java_source_label(path),
                    )
                    if decl > _MAX_JAVA_SOURCE_BYTES:
                        _bump_cov("oversize_skipped")
                    else:
                        _bump_cov("budget_exhausted")
                    return None, 0

        bounded_fn = getattr(ctx, "read_file_bounded", None)
        raw: object = None
        if callable(bounded_fn):
            try:
                bounded_res = bounded_fn(path, max_bytes)
            except Exception:  # noqa: BLE001 — 单文件读取失败不影响其余
                _bump_cov("read_failed")
                return None, max_bytes
            if isinstance(bounded_res, tuple) and len(bounded_res) == 2:
                raw, reason = bounded_res
                if raw is None:
                    if reason:
                        logger.warning(
                            "[%s] Java/Kotlin 源码被有界读取拒收（%s），跳过：%s",
                            self.name,
                            "bounded_read_refused",
                            _java_source_label(path),
                        )
                        rlow = str(reason).lower()
                        if "budget" in rlow:
                            _bump_cov("budget_exhausted")
                        elif any(tok in rlow for tok in ("over", "size", "cap", "limit")):
                            if max_bytes < _MAX_JAVA_SOURCE_BYTES:
                                _bump_cov("budget_exhausted")
                            else:
                                _bump_cov("oversize_skipped")
                        else:
                            _bump_cov("read_failed")
                    else:
                        _bump_cov("read_failed")
                    return None, max_bytes
            else:
                _bump_cov("read_failed")
                return None, max_bytes
        else:
            # A compatibility reader cannot prove a bound before materializing.
            _bump_cov("read_failed")
            return None, 0
        if raw is None:
            _bump_cov("read_failed")
            return None, max_bytes
        if not isinstance(raw, (bytes, bytearray)):
            logger.warning("[%s] read_file 返回非 bytes，跳过：%s", self.name, _java_source_label(path))
            _bump_cov("read_failed")
            return None, 0
        return self._decode_java_source_strict(raw, path, max_bytes=max_bytes)

    def _decode_java_source_strict(
        self, raw: object, path: str, *, max_bytes: int
    ) -> tuple[str | None, int]:
        """解码前校验上限并严格 UTF-8 解码，拒绝截断、代理项与 NUL 字节。"""
        if max_bytes <= 0:
            _bump_cov("budget_exhausted")
            return None, 0
        if isinstance(raw, str):
            if not raw or len(raw) > max_bytes or "\x00" in raw:
                if isinstance(raw, str) and len(raw) > max_bytes:
                    logger.warning(
                        "[%s] Java/Kotlin 源码 %d 字符超上限 %d，跳过：%s",
                        self.name,
                        len(raw),
                        max_bytes,
                        _java_source_label(path),
                    )
                    _bump_cov("oversize_skipped" if len(raw) > _MAX_JAVA_SOURCE_BYTES else "budget_exhausted")
                elif isinstance(raw, str) and "\x00" in raw:
                    _bump_cov("read_failed")
                return None, 0
            try:
                encoded = raw.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                logger.warning("[%s] Java/Kotlin 源码含非法 UTF-8 字符，跳过：%s", self.name, _java_source_label(path))
                _bump_cov("read_failed")
                return None, 0
            if len(encoded) > max_bytes:
                logger.warning(
                    "[%s] Java/Kotlin 源码 %d 字节超上限 %d，跳过：%s",
                    self.name,
                    len(encoded),
                    max_bytes,
                    _java_source_label(path),
                )
                _bump_cov("oversize_skipped" if len(encoded) > _MAX_JAVA_SOURCE_BYTES else "budget_exhausted")
                return None, 0
            return raw, len(encoded)
        if isinstance(raw, (bytes, bytearray)):
            if not raw:
                return None, 0
            if len(raw) > max_bytes:
                logger.warning(
                    "[%s] Java/Kotlin 源码 %d 字节超上限 %d，跳过：%s",
                    self.name,
                    len(raw),
                    max_bytes,
                    _java_source_label(path),
                )
                _bump_cov("oversize_skipped" if len(raw) > _MAX_JAVA_SOURCE_BYTES else "budget_exhausted")
                return None, 0
            try:
                text = bytes(raw).decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                logger.warning("[%s] Java/Kotlin 源码非合法 UTF-8，跳过：%s", self.name, _java_source_label(path))
                _bump_cov("read_failed")
                return None, len(raw)
            if "\x00" in text:
                logger.warning("[%s] Java/Kotlin 源码含 NUL 字节，跳过：%s", self.name, _java_source_label(path))
                _bump_cov("read_failed")
                return None, len(raw)
            return text, len(raw)
        return None, 0

    # ------------------------------------------------------------------
    # 单文件扫描 → 配方候选
    # ------------------------------------------------------------------

    def _scan_file(self, text: str, path: str, rules: _Rules) -> _RecipeCandidate | None:
        """在单文件里聚合配方信号。无 CryptoJS 形态 / 无加密调用 → None。"""
        # 1) CryptoJS 存在性：无任一 token → 直接不是配方文件。
        if not any(tok in text for tok in rules.cryptojs_tokens):
            return None

        # 2) 找加密/解密调用（algo + mode + padding，取附近窗口）。
        call = self._find_crypto_call(text, rules)
        if call is None:
            return None
        algo, mode, padding, call_pos, call_snippet = call

        cand = _RecipeCandidate(
            algo=algo,
            mode=mode,
            padding=padding,
            payload_encoding="base64",
            origin="cryptojs",
            evidence_source="js",
            source=path,
            crypto_call_snippet=call_snippet,
            call_offset=call_pos,
        )

        # 3) 硬编码 key + key_encoding（必须与 enc.parse / AES.crypt 上下文共现）。
        key, key_encoding = self._find_hardcoded_key(text)
        if key:
            cand.key = key
            cand.key_encoding = key_encoding or "utf8"
            cand.key_bytes = _decode_key_bytes_quiet(cand.key, cand.key_encoding)

        # 4) iv 推导式。
        iv_derive, iv_value = self._find_iv_derive(text, key)
        cand.iv_derive = iv_derive
        cand.iv_value = iv_value
        cand.iv_bytes = _decode_static_iv_bytes(
            cand.algo,
            cand.iv_derive,
            cand.iv_value,
            cand.iv_encoding or cand.key_encoding or "utf8",
            cand.key_bytes,
        )

        # 5) 信封字段（在加密调用附近窗口找对象字面量）。
        cand.envelope_fields = self._find_envelope_fields(text, call_pos)

        return cand

    def _scan_java_kotlin(
        self,
        text: str,
        path: str,
        rules: _Rules,
        *,
        evidence_source: str | None = None,
    ) -> list[_RecipeCandidate]:
        """保守提取 Java/Kotlin 同调用点 javax.crypto.Cipher AES(ECB/CBC/GCM) 静态字面量配方。"""
        if "Cipher" not in text or "getInstance" not in text or "init" not in text:
            return []
        is_kotlin = path.replace("\\", "/").lower().endswith(".kt")
        if (
            not is_kotlin and ('"""' in text or re.search(r"\\u+[0-9a-fA-F]{4}", text))
        ) or (is_kotlin and text.count("/*") > 1):
            # Unsupported lexical forms can move apparent Java/Kotlin tokens out of code.
            return []
        ev_source = evidence_source or ("kotlin" if is_kotlin else "java")
        if _exceeds_whole_file_java_caps(text):
            return _extract_java_kotlin_recipes_sliced(
                text,
                path,
                is_kotlin=is_kotlin,
                evidence_source=ev_source,
                snippet_max=rules.snippet_max,
            )
        return _extract_java_kotlin_recipes(
            text,
            path,
            is_kotlin=is_kotlin,
            evidence_source=ev_source,
            snippet_max=rules.snippet_max,
        )

    def _find_crypto_call(
        self, text: str, rules: _Rules
    ) -> tuple[str, str, str, int, str] | None:
        """找首个带 mode/padding 的 AES/DES 加解密调用，返回 (algo, mode, padding, pos, snippet)。

        优先返回窗口内能同时抓到 mode 的调用；都没有则返回首个调用（mode/padding 留空）。
        """
        fallback: tuple[str, str, str, int, str] | None = None
        for m in _CRYPTO_CALL_RE.finditer(text):
            algo_raw = m.group("algo")
            algo = self._normalize_algo(algo_raw)
            start = m.start()
            window = text[start : start + _CALL_WINDOW]
            mode = self._match_alias(_MODE_RE, window, "mode", rules.mode_aliases)
            padding = self._match_alias(_PADDING_RE, window, "pad", rules.padding_aliases)
            snippet = _short(text[max(0, start - 20) : start + 160], rules.snippet_max)
            hit = (algo, mode, padding, start, snippet)
            if mode:
                return hit
            if fallback is None:
                fallback = hit
        return fallback

    @staticmethod
    def _normalize_algo(raw: str) -> str:
        low = raw.lower()
        if low == "aes":
            return "AES"
        if low in ("tripledes", "des3"):
            return "3DES"
        if low == "des":
            return "DES"
        return raw.upper()

    @staticmethod
    def _match_alias(
        pattern: re.Pattern[str], window: str, group: str, aliases: tuple[str, ...]
    ) -> str:
        m = pattern.search(window)
        if m is None:
            return ""
        val = m.group(group)
        low = val.lower()
        for alias in aliases:
            if alias.lower() == low:
                return alias
        return val  # 别名表外仍返回原值（数据化，不硬限）。

    def _find_hardcoded_key(self, text: str) -> tuple[str, str]:
        """找硬编码 key 常量 + 解析方式（utf8/hex）。

        两段式收敛误报：
          1) 抓候选 key 常量 `<var>="<16..64 可见字符>"`；
          2) 确认 <var>（或承接它的形参）出现在 enc.Utf8/Hex.parse(...) 或 AES.(en|de)crypt 上下文。
        key_encoding 由包裹该变量的 enc.Utf8.parse / enc.Hex.parse 决定。
        """
        # 先收集所有 enc.parse(var) 的 (var -> encoding)。
        enc_by_var: dict[str, str] = {}
        for m in _ENC_PARSE_RE.finditer(text):
            var = m.group("var")
            enc = m.group("enc").lower()
            enc_by_var.setdefault(var, "utf8" if enc == "utf8" else "hex")

        # 文件级的主 key 编码（多数场景全局一致）：取出现最多的 enc.parse 编码。
        global_encoding = self._dominant_encoding(text)

        candidates: list[tuple[str, str]] = []
        for m in _KEY_CONST_RE.finditer(text):
            var = m.group("var")
            val = m.group("val")
            # 上下文确认：该常量变量须用于 enc.parse 或 AES.crypt 的 key 位置，
            # 或文件里存在 enc.parse（真样本形态：常量经形参传入 enc.Utf8.parse(t)）。
            if not self._key_var_in_context(text, var):
                continue
            encoding = enc_by_var.get(var) or global_encoding or "utf8"
            candidates.append((val, encoding))

        if not candidates:
            return "", ""
        # 优先 32 长（AES-256，真样本形态），其次 24/16。
        candidates.sort(key=lambda c: (-_aes_len_rank(len(c[0])), len(c[0])))
        return candidates[0]

    @staticmethod
    def _dominant_encoding(text: str) -> str:
        utf8 = len(re.findall(r"\.\s*enc\s*\.\s*Utf8\s*\.\s*parse", text, re.IGNORECASE))
        hexn = len(re.findall(r"\.\s*enc\s*\.\s*Hex\s*\.\s*parse", text, re.IGNORECASE))
        if utf8 == 0 and hexn == 0:
            return ""
        return "utf8" if utf8 >= hexn else "hex"

    @staticmethod
    def _key_var_in_context(text: str, var: str) -> bool:
        """该 key 变量是否出现在加密相关上下文（enc.parse / AES.crypt 的实参）。"""
        v = re.escape(var)
        # 直接 enc.parse(var) / AES.encrypt(_, var) / vu(var+...) / decrypt(_, var,
        patterns = (
            rf"enc\s*\.\s*(?:Utf8|Hex)\s*\.\s*parse\s*\(\s*{v}\s*\)",
            rf"(?:AES|DES|TripleDES)\s*\.\s*(?:en|de)crypt\s*\([^,()]+,\s*{v}\b",
            rf"\b\w+\s*\(\s*{v}\s*\+",  # vu(wl+ts) 形态：key 变量参与 iv 派生拼接
            rf",\s*{v}\s*\)",  # yu(e.data.data, wl) / parse(_, wl) 形态
        )
        return any(re.search(p, text) for p in patterns)

    def _find_iv_derive(self, text: str, key: str) -> tuple[str, str | None]:
        """识别 iv 推导式（真识别四态，不再对任意样本伪造 md5 派生）。

        优先级（按 CryptoJS 实际写法判别）：
          1. MD5(...).toString().substring(0,16)（+ timestamp 拼接） → ``md5(key+ts)[:16]``。
          2. iv 实参是字面量字符串经 enc.X.parse 包裹 → ``fixed``（带 iv_value）。
          3. iv 与 key 用同一变量 → ``same_as_key``。
          4. 都不匹配 → ``unknown``（不伪造推导式；C5b 据此解密会失败但安全降级，
             notes 标注由人复核——避免把 fixed/same_as_key 样本错标成 md5 派生）。
        """
        # 1) md5(key+ts)[:16]：仅认 substring(0,16) 的强形态。
        #    旧实现还有一条"全文出现 MD5 且出现 timestamp 即判 md5 派生"的兜底——但 CryptoJS
        #    bundle 必然打包 MD5 函数、业务里几乎必有时间戳字段，二者全文共现与本样本是否真用
        #    md5(key+ts) 派生 iv 无关，会把 fixed/same_as_key/unknown 样本误标成 md5 派生，
        #    使 C5b 用错 iv 解出"看似成功实则错误"的明文（比解密失败更糟）。故移除该全文兜底，
        #    弱信号一律落 unknown（由人复核，安全降级，绝不伪造推导式）。
        if _IV_MD5_SUBSTR_RE.search(text):
            return "md5(key+ts)[:16]", None

        # 2) 固定 iv：iv:enc.X.parse("<literal>")。
        m = _IV_FIXED_LITERAL_RE.search(text)
        if m is not None:
            return "fixed", m.group("val")

        # 3) iv 同 key：找出包裹 key 常量的变量名，若 iv 实参经同一 enc.parse(<keyvar>) 包裹。
        if key and self._iv_same_as_key(text, key):
            return "same_as_key", None

        # 4) 未识别 → unknown（由人复核，不伪造）。
        return "unknown", None

    @staticmethod
    def _iv_same_as_key(text: str, key: str) -> bool:
        """iv 是否与 key 用同一变量（{iv:enc.X.parse(<v>) …} 且 <v>="<key>"）。"""
        # 找所有 <var>="<key>" 的变量名。
        key_vars = {
            m.group("var")
            for m in _KEY_CONST_RE.finditer(text)
            if m.group("val") == key
        }
        if not key_vars:
            return False
        for m in re.finditer(
            r"""iv\s*:\s*\w+\s*\.\s*enc\s*\.\s*(?:Utf8|Hex)\s*\.\s*parse\s*\(\s*(?P<v>\w+)\s*\)""",
            text,
            re.IGNORECASE,
        ):
            if m.group("v") in key_vars:
                return True
        return False

    def _find_envelope_fields(self, text: str, call_pos: int) -> list[str]:
        """在加密调用附近窗口找信封对象字面量的键（data/timestamp/sign/nonce）。"""
        lo = max(0, call_pos - _CALL_WINDOW)
        hi = min(len(text), call_pos + _CALL_WINDOW)
        window = text[lo:hi]
        found: list[str] = []
        for obj_m in _ENVELOPE_OBJ_RE.finditer(window):
            obj = obj_m.group(0)
            for key_m in _OBJ_KEY_RE.finditer(obj):
                k = key_m.group("key").lower()
                if k not in found:
                    found.append(k)
        # 稳定输出顺序：data,timestamp 在前。
        order = {"data": 0, "timestamp": 1, "sign": 2, "nonce": 3}
        found.sort(key=lambda k: order.get(k, 9))
        return found

    @staticmethod
    def _prefer(best: _RecipeCandidate | None, cand: _RecipeCandidate) -> _RecipeCandidate:
        """多文件命中时择优：信息更全（有 mode + 信封字段 + iv）的优先。"""
        if best is None:
            return cand
        return cand if _legacy_js_score(cand) > _legacy_js_score(best) else best

    @staticmethod
    def _rank_and_dedup(candidates: list[_RecipeCandidate]) -> list[_RecipeCandidate]:
        """确定性排序、语义去重并封顶至 _MAX_RECIPES（8）。

        传统 CryptoJS 配方始终排在 Java/Kotlin 配方之前，保留既有顶层 ``meta["crypto_recipe"]``
        与旧 JS 行为；同源内按完整度、模式强度、密钥字节长及路径/偏移稳定排序。
        """
        ordered = sorted(candidates, key=_candidate_rank_key)
        out: list[_RecipeCandidate] = []
        seen: dict[tuple[Any, ...], _RecipeCandidate] = {}
        for cand in ordered:
            dedup = _candidate_dedup_key(cand)
            retained = seen.get(dedup)
            if retained is not None:
                retained.equivalent_sources = set(sorted(_candidate_origins(retained) | _candidate_origins(cand))[:8])
                continue
            if len(out) < _MAX_RECIPES:
                seen[dedup] = cand
                out.append(cand)
        return out

    # ------------------------------------------------------------------
    # 产出：Lead / Finding / meta
    # ------------------------------------------------------------------

    def _build_lead(self, cand: _RecipeCandidate, rules: _Rules) -> Lead:
        if cand.origin == "javax.crypto.Cipher":
            return self._build_java_lead(cand, rules)
        mode = cand.mode or "?"
        padding = cand.padding or "?"
        key_tail = cand.key[:4] + "…" + cand.key[-4:] if len(cand.key) >= 8 else cand.key
        value = (
            f"{cand.algo}-{mode}/{padding} "
            f"key({cand.key_encoding or '?'},{len(cand.key)}B)={key_tail} "
            f"iv={cand.iv_derive or '?'}"
        )
        envelope = "、".join(cand.envelope_fields) if cand.envelope_fields else "data/timestamp（推定）"
        notes = (
            "自 JS 逆出的应用层加密配方：算法/模式/填充、硬编码 key、iv 推导式、信封字段。"
            f"信封字段：{envelope}。凭此可离线解密全部加密流量，还原接口契约与冒充对象。"
        )
        return Lead(
            category=LeadCategory.CRYPTO_RECIPE,
            value=value,
            subject=None,
            where_to_request="（解密配方，非调证对象）凭此可离线解密全部 {data,timestamp} 信封流量",
            evidence_to_obtain=[
                "用本配方对设备抓包得到的 {data,timestamp} 信封逐条解密，还原 "
                "register/login/webConfig/产品/入金/客服等接口契约与冒充对象(webName)",
            ],
            confidence=Confidence.HIGH,
            advice="建议调证",
            source_refs=[_recipe_evidence(cand, rules)],
            notes=notes,
        )

    def _build_java_lead(self, cand: _RecipeCandidate, rules: _Rules) -> Lead:
        """构造 Java/Kotlin Cipher 配方线索：不泄露原始 key/IV/AAD，标注静态候选边界。"""
        mode = cand.mode or "?"
        padding = cand.padding or "?"
        key_bytes = cand.key_bytes or _decode_key_bytes_quiet(cand.key, cand.key_encoding)
        key_fp = hashlib.sha256(key_bytes).hexdigest()[:8]
        iv_desc = cand.iv_derive or "unknown"
        if cand.iv_derive == "fixed" and cand.iv_bytes:
            iv_fp = hashlib.sha256(cand.iv_bytes).hexdigest()[:8]
            iv_desc = f"fixed({len(cand.iv_bytes)}B,fp={iv_fp})"
        tag_part = f" tag={cand.gcm_tag_bits}b" if mode == "GCM" else ""
        aad_part = " aad=present" if cand.aad is not None else ""
        value = (
            f"{cand.algo}-{mode}/{padding} "
            f"key({cand.key_encoding or '?'},{len(key_bytes)}B,fp={key_fp}) "
            f"iv={iv_desc}{tag_part}{aad_part}"
        )
        notes = (
            "自 Java/Kotlin 同调用点 javax.crypto.Cipher 静态提取的字面量配方候选"
            "（仅静态代码观测，未经运行时流量实证；具体密钥/IV 仅留存于本地 report.json meta）。"
        )
        return Lead(
            category=LeadCategory.CRYPTO_RECIPE,
            value=value,
            subject=None,
            where_to_request="（静态解密配方候选，非调证对象）用于本地离线核验配置或密文载荷",
            evidence_to_obtain=[
                "在本地离线环境中用该候选配方尝试解密已获授权的配置或抓包载荷，核验其是否与目标业务流量匹配",
            ],
            confidence=Confidence.MEDIUM,
            advice="待核",
            source_refs=[_recipe_evidence(cand, rules)],
            notes=notes,
        )

    def _build_finding(self, cand: _RecipeCandidate, rules: _Rules) -> Finding:
        """额外产 Finding 记录硬编码 key 本身（与 js_bundle 的 JS-HARDCODED-AES-KEY 互补：
        这里是从加密调用上下文反查，能抓到裸常量赋值 wl="…"）。"""
        return Finding(
            id=FINDING_RECIPE,
            title="应用层加密配方（硬编码 key + AES 信封）",
            severity=Severity.HIGH,
            category="crypto",
            description=(
                f"JS 中发现应用层加密配方：{cand.algo}-{cand.mode or '?'}/{cand.padding or '?'}，"
                f"硬编码 key（{cand.key_encoding or '?'}，{len(cand.key)} 字节），"
                f"iv 推导 {cand.iv_derive or '?'}。请求/响应以信封 {{data,timestamp}} 传输密文，"
                "凭此配方可离线解密全部加密流量。"
            ),
            recommendation=(
                "研判：用本配方对抓包得到的密文信封解密，还原接口契约（注册/登录/配置/产品/"
                "入金/客服）与冒充对象(webName)；作为还原资金流与冒充关系的关键证据。"
            ),
            evidences=[_recipe_evidence(cand, rules)],
            references=["CWE-798", "CWE-321"],
        )

    def _build_finding_for_recipes(
        self, ranked: list[_RecipeCandidate], rules: _Rules
    ) -> Finding:
        """为排序去重后的配方集生成单条聚合 Finding（单条旧 JS 配方保持逐字一致）。"""
        if len(ranked) == 1 and ranked[0].origin == "cryptojs":
            return self._build_finding(ranked[0], rules)
        evidences = [
            _recipe_evidence(cand, rules, aggregate=True)
            for cand in ranked
            if cand.origin != "cryptojs" or cand is ranked[0]
        ]
        top = ranked[0]
        has_js = any(c.origin == "cryptojs" for c in ranked)
        has_java = any(c.origin == "javax.crypto.Cipher" for c in ranked)
        if has_js and not has_java:
            finding = self._build_finding(top, rules)
            finding.evidences = evidences
            return finding
        source_desc = "JS 与 Java/Kotlin" if (has_js and has_java) else "Java/Kotlin javax.crypto.Cipher"
        top_key_len = len(top.key_bytes) if top.key_bytes else len(top.key)
        return Finding(
            id=FINDING_RECIPE,
            title="应用层加密配方（静态字面量 AES 密钥候选）",
            severity=Severity.HIGH,
            category="crypto",
            description=(
                f"在 {source_desc} 中静态提取到 {len(ranked)} 条加密配方候选"
                f"（主配方：{top.algo}-{top.mode or '?'}/{top.padding or '?'}，"
                f"key 编码 {top.key_encoding or '?'}，{top_key_len} 字节，"
                f"iv={top.iv_derive or '?'}）。原始密钥与 IV 仅写入本地 report.json meta，"
                "需结合离线配置或抓包载荷核验实际业务用途。"
            ),
            recommendation=(
                "研判：在本地受控环境下用 meta.crypto_recipe 中的显式配方尝试解密已授权获取的"
                "配置对象或密文载荷，核实后再关联接口契约与基础设施。"
            ),
            evidences=evidences,
            references=["CWE-798", "CWE-321"],
            confidence=Confidence.HIGH if has_js else Confidence.MEDIUM,
            kind=FINDING_KIND_INFERENCE,
        )

    @staticmethod
    def _to_meta(cand: _RecipeCandidate) -> dict[str, Any]:
        """结构化配方落 meta，供 C5b（appcrypto.CryptoRecipe.from_meta / recipes_from_meta）自动解密。"""
        if cand.origin == "javax.crypto.Cipher":
            item: dict[str, Any] = {
                "algo": cand.algo,
                "mode": cand.mode,
                "padding": cand.padding,
                "segment_size": 128,
                "key": cand.key,
                "key_encoding": cand.key_encoding,
                "iv_derive": cand.iv_derive,
                "iv_value": cand.iv_value,
                "iv_encoding": cand.iv_encoding,
                "payload_encoding": cand.payload_encoding or "auto",
                "origin": "javax.crypto.Cipher",
                "source": cand.source,
                "source_kind": "verified_jadx" if cand.evidence_source == "jadx" else "apk_source",
                "decode_eligible": _is_recipe_decode_eligible(cand),
            }
            if cand.source_digest is not None:
                item["source_sha256"] = cand.source_digest
                item["source_call_offset"] = cand.call_offset
                item["source_call_offset_unit"] = "unicode_codepoint"
            if cand.mode == "GCM":
                item["gcm_tag_bits"] = cand.gcm_tag_bits
                if cand.aad is not None:
                    item["aad"] = cand.aad
            return item
        mode = cand.mode or "CFB"
        iv_derive = (
            "none"
            if mode.strip().upper() == "ECB" and not cand.iv_value
            else (cand.iv_derive or "unknown")
        )
        return {
            "algo": cand.algo,
            "mode": mode,
            "padding": cand.padding or "Pkcs7",
            "segment_size": 128,  # CryptoJS CFB 默认 128，JS 读不出，记默认留扩展位。
            "key": cand.key,
            "key_encoding": cand.key_encoding or "utf8",
            # iv_derive 忠实落 cand 值（含 unknown/fixed/same_as_key）——不再无脑兜成 md5，
            # 避免把 fixed/same_as_key/未识别样本错标成 md5 派生导致 C5b 误解密。
            "iv_derive": iv_derive,
            "iv_value": cand.iv_value,
            "envelope_fields": list(cand.envelope_fields) or ["data", "timestamp"],
            "payload_encoding": "base64",  # 裸 base64（无 Salted__ 前缀）；C5b auto 兜底也试 hex。
            "origin": "cryptojs",
            "source": cand.source,
            "decode_eligible": _is_recipe_decode_eligible(cand),
        }

    # ------------------------------------------------------------------
    # IO / 规则加载（与 js_bundle 同范式）
    # ------------------------------------------------------------------

    def _read_text(self, ctx: "AnalysisContext", path: str) -> str | None:
        try:
            raw = ctx.read_file(path)
        except Exception:  # noqa: BLE001 — 单文件读取失败不影响其余
            logger.exception("[%s] 读取文件失败，跳过：%s", self.name, path)
            _bump_cov("read_failed")
            return None
        if raw is None:
            _bump_cov("read_failed")
            return None
        if not isinstance(raw, (bytes, bytearray)):
            logger.warning("[%s] read_file 返回非 bytes，跳过：%s", self.name, path)
            _bump_cov("read_failed")
            return None
        if not raw:
            return None
        data = bytes(raw)
        if len(data) > _MAX_SCAN_BYTES:
            # 巨型/炸弹文件：截断到扫描上限再 decode+正则，绝不整解码 ≤500MB 打爆内存/CPU（合法 bundle 无损）。
            logger.warning(
                "[%s] 文件 %d 字节超扫描上限 %d，只扫前 %d 字节：%s",
                self.name, len(data), _MAX_SCAN_BYTES, _MAX_SCAN_BYTES, path,
            )
            _bump_cov("content_truncated")
            data = data[:_MAX_SCAN_BYTES]
        try:
            return data.decode("utf-8", errors="ignore")
        except Exception:  # noqa: BLE001 — utf-8 errors=ignore 几乎不抛，仅防御
            logger.exception("[%s] utf-8 解码失败，跳过：%s", self.name, path)
            _bump_cov("read_failed")
            return None

    def _load_rules(self) -> _Rules:
        data = load_rules(_RULES_NAME)

        tokens: list[str] = list(_FALLBACK_CRYPTOJS_TOKENS)
        modes: list[str] = list(_FALLBACK_MODE_ALIASES)
        paddings: list[str] = list(_FALLBACK_PADDING_ALIASES)
        envelope: list[str] = list(_FALLBACK_ENVELOPE_FIELDS)
        snippet_max = _DEFAULT_SNIPPET_MAX

        if isinstance(data, dict):
            t = _as_str_list(data.get("cryptojs_tokens"))
            if t:
                tokens = t
            m = _as_str_list(data.get("mode_aliases"))
            if m:
                modes = m
            p = _as_str_list(data.get("padding_aliases"))
            if p:
                paddings = p
            e = _as_str_list(data.get("envelope_fields"))
            if e:
                envelope = e
            sm = data.get("snippet_max")
            if isinstance(sm, int) and sm > 0:
                snippet_max = sm
        elif data:
            logger.warning(
                "[%s] 规则顶层应为 dict，实际 %s；使用内置兜底",
                self.name,
                type(data).__name__,
            )

        return _Rules(
            cryptojs_tokens=tuple(tokens),
            mode_aliases=tuple(modes),
            padding_aliases=tuple(paddings),
            envelope_fields=tuple(envelope),
            snippet_max=snippet_max,
        )


# ---------------------------------------------------------------------------
# 模块级工具
# ---------------------------------------------------------------------------


def _aes_len_rank(n: int) -> int:
    """AES key 长度优先级（32 最优，其次 24/16）。非典型长度排最后。"""
    return {32: 3, 24: 2, 16: 1}.get(n, 0)


# ---------------------------------------------------------------------------
# 排序、语义去重与编码辅助
# ---------------------------------------------------------------------------

_STRICT_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
_JAVA_MODE_RANK: dict[str, int] = {"GCM": 0, "CBC": 1, "ECB": 2}
_JAVA_PAD_RANK: dict[str, int] = {"NoPadding": 0, "PKCS5Padding": 1, "PKCS7Padding": 2}


def _normalize_padding_key(padding: str) -> str:
    low = (padding or "").strip().lower()
    if low in ("pkcs7", "pkcs5", "pkcs7padding", "pkcs5padding"):
        return "pkcs7"
    if low in ("nopadding", "none", ""):
        return "nopadding"
    return low


def _decode_key_bytes_quiet(key: str, encoding: str) -> bytes:
    raw = key or ""
    if not raw:
        return b""
    enc = (encoding or "utf8").lower()
    if enc == "hex":
        if len(raw) % 2 == 0 and _STRICT_HEX_RE.fullmatch(raw) is not None:
            try:
                return bytes.fromhex(raw)
            except ValueError:
                return b""
        return b""
    if enc == "base64":
        decoded = _strict_b64_decode(raw)
        return decoded if decoded is not None else b""
    if enc == "utf8":
        return raw.encode("utf-8")
    return b""


def _strict_b64_decode(raw: str) -> bytes | None:
    cleaned = raw.replace("\r", "").replace("\n", "")
    if not cleaned or len(cleaned) % 4 != 0:
        return None
    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(decoded).decode("ascii") != cleaned:
        return None
    return decoded


def _decode_static_iv_bytes(
    algo: str,
    iv_derive: str,
    iv_value: str | None,
    iv_encoding: str,
    key_bytes: bytes,
) -> bytes:
    derive = (iv_derive or "").lower()
    if derive == "fixed":
        if not iv_value:
            return b""
        return _decode_key_bytes_quiet(iv_value, iv_encoding)
    if derive == "same_as_key":
        block = 8 if algo.upper() in ("DES", "3DES", "TRIPLEDES", "DES3") else 16
        return key_bytes[:block]
    return b""


def _legacy_js_score(c: _RecipeCandidate) -> int:
    return (
        (2 if c.mode else 0)
        + (1 if c.padding else 0)
        + (2 if c.envelope_fields else 0)
        + (1 if c.iv_derive and c.iv_derive != "unknown" else 0)
        + (1 if len(c.key) == 32 else 0)
    )


def _java_source_label(path: str) -> str:
    digest = hashlib.sha256(path.encode("utf-8", errors="surrogatepass")).hexdigest()
    return f"java-source:{digest}"


def _recipe_evidence(cand: _RecipeCandidate, rules: _Rules, *, aggregate: bool = False) -> Evidence:
    """只有 JS 保留原始位置；单条 JS 的历史来源标签固定为 js。"""
    is_js = cand.origin == "cryptojs"
    source = "js" if is_js else "java"
    if aggregate or not is_js:
        source = cand.evidence_source or source
    return Evidence(
        source=source,
        location=cand.source if is_js else _java_source_label(cand.source),
        snippet=_short(cand.crypto_call_snippet, rules.snippet_max),
    )


def _candidate_origins(cand: _RecipeCandidate) -> set[str]:
    location = f"{cand.evidence_source}:{cand.source}:{cand.call_offset}"
    return cand.equivalent_sources | {hashlib.sha256(location.encode("utf-8", errors="surrogatepass")).hexdigest()}


def _candidate_dedup_key(cand: _RecipeCandidate) -> tuple[Any, ...]:
    mode_up = (cand.mode or ("CFB" if cand.origin == "cryptojs" else "")).upper()
    pad = cand.padding or ("Pkcs7" if cand.origin == "cryptojs" else "")
    key_enc = cand.key_encoding or "utf8"
    key_bytes = cand.key_bytes or _decode_key_bytes_quiet(cand.key, key_enc)
    iv_derive = (cand.iv_derive or "unknown").lower()
    iv_bytes = cand.iv_bytes or _decode_static_iv_bytes(
        cand.algo,
        iv_derive,
        cand.iv_value,
        cand.iv_encoding or key_enc,
        key_bytes,
    )
    payload_enc = (cand.payload_encoding or "base64").lower()
    return (
        (cand.algo or "").upper(),
        mode_up,
        _normalize_padding_key(pad),
        128 if mode_up.startswith("CFB") else 0,
        key_bytes,
        iv_derive,
        hashlib.sha256(cand.key.encode("utf-8")).digest() if iv_derive == "md5(key+ts)[:16]" else b"",
        iv_bytes,
        cand.gcm_tag_bits if mode_up == "GCM" else 0,
        cand.aad or "",
        payload_enc,
    )


def _is_recipe_decode_eligible(cand: _RecipeCandidate) -> bool:
    """Whether static parameters are complete and deterministic enough for decryption."""
    algo_raw = (cand.algo or "").strip().upper()
    if algo_raw in ("3DES", "TRIPLEDES", "DES3"):
        algo = "3DES"
    elif algo_raw in ("AES", "DES"):
        algo = algo_raw
    else:
        return False

    key_enc = (cand.key_encoding or ("utf8" if cand.origin == "cryptojs" else "")).strip().lower()
    key_bytes = cand.key_bytes or _decode_key_bytes_quiet(cand.key, key_enc)
    if algo == "AES":
        if len(key_bytes) not in (16, 24, 32):
            return False
        block_size = 16
    elif algo == "DES":
        if len(key_bytes) != 8:
            return False
        block_size = 8
    else:
        if len(key_bytes) not in (16, 24):
            return False
        block_size = 8

    mode = (cand.mode or ("CFB" if cand.origin == "cryptojs" else "")).strip().upper()
    pad_raw = (cand.padding or ("Pkcs7" if cand.origin == "cryptojs" else "")).strip().lower()
    if pad_raw in ("pkcs7", "pkcs5", "pkcs7padding", "pkcs5padding"):
        padding = "pkcs7"
    elif pad_raw in ("nopadding", "none"):
        padding = "nopadding"
    else:
        return False

    iv_derive = (cand.iv_derive or ("unknown" if cand.origin == "cryptojs" else "")).strip().lower()
    if mode == "ECB":
        return padding in ("pkcs7", "nopadding") and iv_derive in ("none", "", "unknown")

    iv_bytes = cand.iv_bytes or _decode_static_iv_bytes(
        cand.algo,
        iv_derive,
        cand.iv_value,
        cand.iv_encoding or key_enc,
        key_bytes,
    )
    if mode == "GCM":
        return (
            algo == "AES"
            and padding == "nopadding"
            and cand.gcm_tag_bits in (96, 104, 112, 120, 128)
            and iv_derive == "fixed"
            and 8 <= len(iv_bytes) <= 128
        )
    if mode in ("CBC", "CFB", "CFB8", "CFB128"):
        if padding not in ("pkcs7", "nopadding"):
            return False
        if iv_derive in ("md5(key+ts)[:16]", "md5(key+ts)", "md5"):
            return block_size == 16
        if iv_derive == "same_as_key":
            return len(key_bytes) >= block_size
        if iv_derive == "fixed":
            return len(iv_bytes) == block_size
        return False
    return False


def _candidate_rank_key(cand: _RecipeCandidate) -> tuple[Any, ...]:
    source_norm = cand.source.replace("\\", "/")
    key_enc = cand.key_encoding or "utf8"
    key_bytes = cand.key_bytes or _decode_key_bytes_quiet(cand.key, key_enc)
    iv_bytes = cand.iv_bytes or _decode_static_iv_bytes(
        cand.algo,
        cand.iv_derive or "unknown",
        cand.iv_value,
        cand.iv_encoding or key_enc,
        key_bytes,
    )
    elig_rank = 0 if _is_recipe_decode_eligible(cand) else 1
    if cand.origin == "cryptojs":
        # Python's stable sort preserves the singular recipe's legacy scan-order tie-break.
        return (elig_rank, 0, -_legacy_js_score(cand))
    return (
        elig_rank,
        1,
        0 if cand.evidence_source == "jadx" else 1,
        _JAVA_MODE_RANK.get(cand.mode.upper(), 9),
        -_aes_len_rank(len(key_bytes)),
        _JAVA_PAD_RANK.get(cand.padding, 9),
        -(cand.gcm_tag_bits if cand.mode.upper() == "GCM" else 0),
        source_norm,
        cand.call_offset,
        cand.algo,
        cand.mode,
        cand.padding,
        key_bytes.hex(),
        cand.iv_derive,
        iv_bytes.hex(),
        cand.aad or "",
    )


# ---------------------------------------------------------------------------
# Java / Kotlin javax.crypto.Cipher 同调用点静态字面量提取
# ---------------------------------------------------------------------------

_JAVA_KEYWORDS: frozenset[str] = frozenset(
    {
        "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char",
        "class", "const", "continue", "default", "do", "double", "else", "enum",
        "extends", "false", "final", "finally", "float", "for", "fun", "goto", "if",
        "implements", "import", "in", "instanceof", "int", "interface", "is", "long",
        "native", "new", "null", "object", "override", "package", "private",
        "protected", "public", "record", "return", "short", "static", "strictfp",
        "super", "switch", "synchronized", "this", "throw", "throws", "transient",
        "true", "try", "val", "var", "void", "volatile", "when", "while",
    }
)
_JAVA_TYPE_NAME_RE = re.compile(
    r"(?<!\.)\b(?:class|interface|enum|record|object)\s+(?P<name>[A-Za-z_$][\w$]*)"
)
_JAVA_COMPANION_RE = re.compile(r"\bcompanion\s+object\b")
_JAVA_INIT_CALL_RE = re.compile(r"(?<![.\w$])(?P<recv>[A-Za-z_$][\w$]*)\s*\.\s*init\s*\(")
_JAVA_THIS_LHS_RE = re.compile(r"(?:^|[;{},])\s*this\s*\.\s*(?P<var>[A-Za-z_$][\w$]*)\s*=\s*$")
_JAVA_BARE_LHS_RE = re.compile(r"(?:^|[;{},])\s*(?P<var>[A-Za-z_$][\w$]*)\s*=\s*$")
_JAVA_COMPOUND_LHS_RE = re.compile(
    r"(?:^|[;{},])[^;{},]*?(?P<this>this\s*\.\s*)?(?<![.\w$])(?P<var>[A-Za-z_$][\w$]*)\s*$"
)
_JAVA_BYTE_CAST_RE = re.compile(r"^\(\s*byte\s*\)\s*")
_KOTLIN_TO_BYTE_RE = re.compile(r"\.\s*toByte\s*\(\s*\)\s*$")
_JAVA_BYTES_METHOD_RE = re.compile(
    r"\.\s*(?P<method>getBytes|toByteArray|encodeToByteArray)\s*$"
)
_KOTLIN_APPLY_RE = re.compile(r"^\s*\.\s*(?P<fn>apply|also)\s*\{")
_KOTLIN_BARE_INIT_RE = re.compile(r"(?<![.\w$])init\s*\(")
_KOTLIN_LAMBDA_PARAM_RE = re.compile(r"^\s*(?P<param>[A-Za-z_$][\w$]*)\s*->")
_QUALIFIED_FIELD_RE = re.compile(
    r"^(?P<owner>[A-Za-z_$][\w$]*)\s*\.\s*(?P<var>[A-Za-z_$][\w$]*)$"
)
_HEX4_RE = re.compile(r"^[0-9a-fA-F]{4}$")


_KOTLIN_SCOPE_FN_RE = re.compile(r"\.\s*(?:apply|also|let|run)\s*$")
_KOTLIN_EXPLICIT_LAMBDA_PARAMS_RE = re.compile(
    r"^\s*(?P<params>[A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)*)\s*->"
)
_JAVA_LOOP_HEADER_RE = re.compile(r"(?:^|[;{}])\s*(?:for|while|do)\b")
_JAVA_BARE_FUN_RE = re.compile(r"(?:^|[;{}])\s*(?:(?:public|private|protected|internal|inline|suspend|override|open|final|tailrec|operator|infix)\s+)*fun\b")
_MAX_AST_DEPTH = 12


@dataclass(frozen=True)
class _JavaScope:
    idx: int
    parent: int | None
    kind: str  # file|type|method|control
    open_idx: int
    close_idx: int
    name: str
    params: frozenset[str] = frozenset()
    is_companion: bool = False
    is_loop: bool = False


@dataclass(frozen=True)
class _JavaAssign:
    var: str
    pos: int
    scope_idx: int
    rhs_start: int
    rhs_end: int
    is_mutation: bool = False
    is_bare_reassign: bool = False
    is_this_field: bool = False


def _mask_java_kotlin(text: str, *, is_kotlin: bool) -> str:
    """等长掩码：注释与字符串/字符字面量内容置空，保留定界符与换行以对齐下标。"""
    chars = list(text)
    n = len(chars)
    i = 0
    while i < n:
        ch = chars[i]
        if ch == "/" and i + 1 < n and chars[i + 1] == "/":
            chars[i] = " "
            chars[i + 1] = " "
            i += 2
            while i < n and chars[i] not in "\r\n":
                chars[i] = " "
                i += 1
            continue
        if ch == "/" and i + 1 < n and chars[i + 1] == "*":
            chars[i] = " "
            chars[i + 1] = " "
            i += 2
            while i < n:
                if chars[i] == "*" and i + 1 < n and chars[i + 1] == "/":
                    chars[i] = " "
                    chars[i + 1] = " "
                    i += 2
                    break
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
            continue
        if is_kotlin and ch == '"' and i + 2 < n and chars[i + 1] == '"' and chars[i + 2] == '"':
            i += 3
            while i < n:
                if chars[i] == '"' and i + 2 < n and chars[i + 1] == '"' and chars[i + 2] == '"':
                    while i + 3 < n and chars[i + 3] == '"':
                        chars[i] = " "
                        i += 1
                    i += 3
                    break
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
            continue
        if ch == '"':
            i += 1
            while i < n:
                c = chars[i]
                if c == "\n":
                    break
                if c == "\\" and i + 1 < n:
                    chars[i] = " "
                    if chars[i + 1] != "\n":
                        chars[i + 1] = " "
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    break
                chars[i] = " "
                i += 1
            continue
        if ch == "'":
            i += 1
            while i < n:
                c = chars[i]
                if c == "\n":
                    break
                if c == "\\" and i + 1 < n:
                    chars[i] = " "
                    if chars[i + 1] != "\n":
                        chars[i + 1] = " "
                    i += 2
                    continue
                if c == "'":
                    i += 1
                    break
                chars[i] = " "
                i += 1
            continue
        i += 1
    return "".join(chars)


def _trim_span(masked: str, start: int, end: int) -> tuple[int, int]:
    while start < end and masked[start].isspace():
        start += 1
    while end > start and masked[end - 1].isspace():
        end -= 1
    return start, end


def _find_matching_delim(
    masked: str, open_idx: int, open_ch: str, close_ch: str
) -> int | None:
    if open_idx < 0 or open_idx >= len(masked) or masked[open_idx] != open_ch:
        return None
    pairs = {"(": ")", "{": "}", "[": "]"}
    closers = {")", "}", "]"}
    stack: list[str] = [close_ch]
    i = open_idx + 1
    n = len(masked)
    while i < n:
        ch = masked[i]
        expected = pairs.get(ch)
        if expected is not None:
            stack.append(expected)
        elif ch in closers:
            if not stack or stack[-1] != ch:
                return None
            stack.pop()
            if not stack:
                return i
        i += 1
    return None


def _unwrap_parens(masked: str, start: int, end: int) -> tuple[int, int]:
    start, end = _trim_span(masked, start, end)
    for _ in range(16):
        if end - start < 2 or masked[start] != "(" or masked[end - 1] != ")":
            break
        if end - start > 4096:
            return start, start
        close = _find_matching_delim(masked[start:end], 0, "(", ")")
        if close != end - start - 1:
            break
        start, end = _trim_span(masked, start + 1, end - 1)
    else:
        if end - start >= 2 and masked[start] == "(" and masked[end - 1] == ")":
            return start, start
    return start, end


def _split_top_level(
    masked: str, start: int, end: int, sep: str, *, allow_trailing_empty: bool = False
) -> list[tuple[int, int]] | None:
    """在掩码片段上按顶层分隔符切分（忽略嵌套 ()/[]/{} 内分隔符）。"""
    s0, e0 = _trim_span(masked, start, end)
    if s0 >= e0:
        return []
    parts: list[tuple[int, int]] = []
    depth_p = 0
    depth_b = 0
    depth_c = 0
    cur = s0
    i = s0
    while i < e0:
        ch = masked[i]
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p -= 1
            if depth_p < 0:
                return None
        elif ch == "[":
            depth_b += 1
        elif ch == "]":
            depth_b -= 1
            if depth_b < 0:
                return None
        elif ch == "{":
            depth_c += 1
        elif ch == "}":
            depth_c -= 1
            if depth_c < 0:
                return None
        elif ch == sep and depth_p == 0 and depth_b == 0 and depth_c == 0:
            ps, pe = _trim_span(masked, cur, i)
            if ps >= pe:
                return None
            parts.append((ps, pe))
            cur = i + 1
        i += 1
    if depth_p != 0 or depth_b != 0 or depth_c != 0:
        return None
    ps, pe = _trim_span(masked, cur, e0)
    if ps >= pe:
        if allow_trailing_empty and parts:
            return parts
        return None
    parts.append((ps, pe))
    return parts


def _decode_string_literal(raw: str, *, is_kotlin: bool) -> str | None:
    """保守解码 Java/Kotlin 字符串字面量；拒绝 Kotlin 插值与未知转义。"""
    if is_kotlin and len(raw) >= 6 and raw.startswith('"""') and raw.endswith('"""'):
        inner = raw[3:-3]
        if "$" in inner:
            return None
        return inner
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        return None
    inner = raw[1:-1]
    if is_kotlin and _KOTLIN_INTERP_RE.search(inner):
        return None
    out: list[str] = []
    i = 0
    n = len(inner)
    simple_escapes = {
        "\\": "\\",
        '"': '"',
        "'": "'",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "b": "\b",
        "f": "\f",
    }
    while i < n:
        ch = inner[i]
        if ch == "\n" or ch == "\r":
            return None
        if is_kotlin and ch == "$" and i + 1 < n and (
            inner[i + 1] == "{" or inner[i + 1] == "_" or inner[i + 1].isalpha()
        ):
            return None
        if ch == "\\":
            if i + 1 >= n:
                return None
            nxt = inner[i + 1]
            if nxt in simple_escapes:
                out.append(simple_escapes[nxt])
                i += 2
                continue
            if is_kotlin and nxt == "$":
                out.append("$")
                i += 2
                continue
            if nxt == "u":
                hex_part = inner[i + 2 : i + 6]
                if len(hex_part) != 4 or _HEX4_RE.fullmatch(hex_part) is None:
                    return None
                code = int(hex_part, 16)
                if 0xD800 <= code <= 0xDFFF:
                    return None
                out.append(chr(code))
                i += 6
                continue
            return None
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_param_names(header: str) -> frozenset[str]:
    """从方法 / catch / lambda 头提取形参名，防止形参遮蔽同名类常量。"""
    # 先找最后一个非注解的顶层 (...) 作为形参列表。
    paren_spans: list[tuple[int, int]] = []
    i = 0
    n = len(header)
    while i < n:
        if header[i] == "(":
            close = _find_matching_delim(header, i, "(", ")")
            if close is not None:
                prefix = header[:i].rstrip()
                if not re.search(r"@[A-Za-z0-9_$.]+$", prefix):
                    paren_spans.append((i, close))
                i = close + 1
                continue
        i += 1
    if not paren_spans:
        m_arrow = re.search(r"([A-Za-z_$][\w$]*)\s*->\s*$", header)
        if m_arrow and m_arrow.group(1) not in _JAVA_KEYWORDS:
            return frozenset({m_arrow.group(1)})
        return frozenset()

    open_p, close_p = paren_spans[-1]
    body = header[open_p + 1 : close_p].strip()
    if not body:
        return frozenset()

    # 切分参数（跳过泛型 <...> 和嵌套 ()/[]/{} 内的逗号）。
    chunks: list[str] = []
    cur = 0
    d_p = d_b = d_c = d_a = 0
    for idx, ch in enumerate(body):
        if ch == "(":
            d_p += 1
        elif ch == ")":
            d_p = max(0, d_p - 1)
        elif ch == "[":
            d_b += 1
        elif ch == "]":
            d_b = max(0, d_b - 1)
        elif ch == "{":
            d_c += 1
        elif ch == "}":
            d_c = max(0, d_c - 1)
        elif ch == "<":
            d_a += 1
        elif ch == ">":
            d_a = max(0, d_a - 1)
        elif ch == "," and d_p == 0 and d_b == 0 and d_c == 0 and d_a == 0:
            chunks.append(body[cur:idx])
            cur = idx + 1
    chunks.append(body[cur:])

    names: set[str] = set()
    for raw_param in chunks:
        seg = raw_param.strip()
        if not seg:
            continue
        # 去掉 Kotlin 默认值 = ...
        eq_pos = seg.find("=")
        if eq_pos >= 0:
            seg = seg[:eq_pos].strip()
        colon_pos = seg.find(":")
        if colon_pos >= 0:
            # Kotlin: [val|var] name: Type
            lhs = seg[:colon_pos].strip()
            tokens = re.findall(r"[A-Za-z_$][\w$]*", lhs)
            if tokens and tokens[-1] not in _JAVA_KEYWORDS:
                names.add(tokens[-1])
        else:
            # Java: [final] Type name[]
            seg = re.sub(r"(?:\[\s*\])+\s*$", "", seg).strip()
            tokens = re.findall(r"[A-Za-z_$][\w$]*", seg)
            if tokens and tokens[-1] not in _JAVA_KEYWORDS:
                names.add(tokens[-1])
    return frozenset(names)


def _is_array_initializer_brace(masked: str, open_idx: int) -> bool:
    j = open_idx - 1
    while j >= 0 and masked[j].isspace():
        j -= 1
    if j < 0:
        return False
    return masked[j] in ("]", "=", ",", "(")


def _build_java_scopes(masked: str) -> list[_JavaScope]:
    """基于掩码文本的花括号栈构造作用域树（数组初始化器不入作用域树）。"""
    brace_pairs: list[tuple[int, int]] = []
    stack: list[int] = []
    for idx, ch in enumerate(masked):
        if ch == "{":
            stack.append(idx)
        elif ch == "}" and stack:
            open_idx = stack.pop()
            if not _is_array_initializer_brace(masked, open_idx):
                brace_pairs.append((open_idx, idx))
    brace_pairs.sort(key=lambda pair: pair[0])

    scopes: list[_JavaScope] = [
        _JavaScope(idx=0, parent=None, kind="file", open_idx=0, close_idx=len(masked), name="")
    ]
    active: list[int] = [0]

    for open_idx, close_idx in brace_pairs:
        while len(active) > 1 and scopes[active[-1]].close_idx < open_idx:
            active.pop()
        parent_idx = active[-1]

        # 回溯头文本到前一个语句/块定界符（至多 300 字符）。
        parent_boundary = scopes[parent_idx].open_idx + (1 if parent_idx > 0 else 0)
        lo = max(parent_boundary, open_idx - 300)
        hdr_start = lo
        for k in range(open_idx - 1, lo - 1, -1):
            if masked[k] in (";", "{", "}"):
                hdr_start = k + 1
                break
        header = masked[hdr_start:open_idx]

        is_companion = bool(_JAVA_COMPANION_RE.search(header))
        is_loop = bool(_JAVA_LOOP_HEADER_RE.search(header))
        is_kt_scope_fn = bool(_KOTLIN_SCOPE_FN_RE.search(header))
        parent_kind = scopes[parent_idx].kind
        body_head = masked[open_idx + 1 : min(close_idx, open_idx + 80)]
        m_kt_lambda = _KOTLIN_EXPLICIT_LAMBDA_PARAMS_RE.match(body_head)
        kt_lambda_params: frozenset[str] = frozenset()
        if m_kt_lambda is not None:
            raw_lp = m_kt_lambda.group("params")
            kt_lambda_params = frozenset(
                p.strip()
                for p in raw_lp.split(",")
                if p.strip() and p.strip() not in _JAVA_KEYWORDS
            )
        if re.search(r"\.\s*(?:also|let)\s*$", header) and not kt_lambda_params:
            kt_lambda_params = frozenset({"it"})

        if hdr_start == lo and lo > parent_boundary:
            kind, name, params = "opaque", "", frozenset()
        elif _JAVA_CONTROL_HEADER_RE.search(header) or is_kt_scope_fn or m_kt_lambda is not None:
            kind = "control"
            name = ""
            params = _extract_param_names(header) | kt_lambda_params
        elif is_companion or _JAVA_TYPE_HEADER_RE.search(header):
            kind = "type"
            m_name = _JAVA_TYPE_NAME_RE.search(header)
            name = m_name.group("name") if m_name else ""
            params = frozenset()
        elif re.search(r"\bnew\s+[A-Za-z0-9_$.<>]+\s*\(", header):
            kind = "type"
            name = ""
            params = frozenset()
        elif "@" in header:
            kind, name, params = "opaque", "", frozenset()
        elif parent_kind in ("method", "control") and not _JAVA_BARE_FUN_RE.search(header):
            # 方法体内的裸块 `{ ... }` 或尾随 lambda 归入同方法控制块，可见外层局部变量。
            kind = "control"
            name = ""
            params = kt_lambda_params
        else:
            kind = "method"
            m_mname = re.search(r"([A-Za-z_$][\w$]*)\s*\(", header)
            name = m_mname.group(1) if m_mname else ""
            params = _extract_param_names(header)

        new_idx = len(scopes)
        scopes.append(
            _JavaScope(
                idx=new_idx,
                parent=parent_idx,
                kind=kind,
                open_idx=open_idx,
                close_idx=close_idx,
                name=name,
                params=params,
                is_companion=is_companion,
                is_loop=is_loop,
            )
        )
        active.append(new_idx)

    return scopes


def _scan_rhs_end(masked: str, rhs_start: int, limit: int, *, is_kotlin: bool = False) -> int:
    """从 '=' 后扫到当前赋值 RHS 结尾（兼容 Java 分号与 Kotlin 换行语句）。"""
    n = min(limit, len(masked))
    i = rhs_start
    d_p = d_b = d_c = 0
    seen_non_ws = False
    last_non_ws = ""
    while i < n:
        ch = masked[i]
        if ch == "(":
            d_p += 1
            seen_non_ws = True
            last_non_ws = ch
        elif ch == ")":
            if d_p == 0:
                return i
            d_p -= 1
            last_non_ws = ch
        elif ch == "[":
            d_b += 1
            seen_non_ws = True
            last_non_ws = ch
        elif ch == "]":
            if d_b == 0:
                return i
            d_b -= 1
            last_non_ws = ch
        elif ch == "{":
            d_c += 1
            seen_non_ws = True
            last_non_ws = ch
        elif ch == "}":
            if d_c == 0:
                return i
            d_c -= 1
            last_non_ws = ch
        elif d_p == 0 and d_b == 0 and d_c == 0:
            if ch in (";", ","):
                return i
            if is_kotlin and ch == "\n" and seen_non_ws:
                if last_non_ws not in ("+", ".", ",", "?", ":", "=", "(", "[", "{", "-"):
                    j = i + 1
                    while j < n and masked[j] in (" ", "\t", "\r", "\n"):
                        j += 1
                    if j >= n or masked[j] not in (".", "+", "?", ":"):
                        return i
                    i = j
                    continue
            elif not ch.isspace():
                seen_non_ws = True
                last_non_ws = ch
        elif not ch.isspace():
            seen_non_ws = True
            last_non_ws = ch
        i += 1
    return n


class _JavaFileIndex:
    """单份 Java/Kotlin 源码的作用域与保守字面量解析器。"""

    def __init__(self, text: str, *, is_kotlin: bool) -> None:
        self.text = text
        self.is_kotlin = is_kotlin
        self.masked = _mask_java_kotlin(text, is_kotlin=is_kotlin)
        self.resolve_work_remaining = 32 * 1024 * 1024
        self.assignment_index_complete = True
        self.has_unmodeled_control = (
            "->" in self.masked or re.search(r"\b(?:val|var)\s*\(", self.masked) is not None
            if is_kotlin else "->" in self.masked or re.search(
                r"\b(?:for|switch|while)\s*\(|\b(?:instanceof|do)\b|(?:^|[;{}])\s*[A-Za-z_$][\w$]*\s*:", self.masked,
            ) is not None
        )
        self.java_inheritance_unverified = (
            not is_kotlin and re.search(r"\b(?:extends|implements|enum)\b", self.masked) is not None
        )
        self.has_java_static_imports = not is_kotlin and re.search(
            r"\bimport\s+static\b", self.masked,
        ) is not None
        self.api_imports: dict[str, set[str]] = {}
        for line in self.masked.splitlines():
            fields = line.strip().removesuffix(";").split()
            if not fields or fields[0] != "import" or len(fields) not in {2, 4}:
                continue
            fq = fields[1]
            if re.fullmatch(r"[\w$.]+", fq) is None:
                continue
            alias = None
            if len(fields) == 4:
                if fields[2] != "as" or re.fullmatch(r"\w+", fields[3]) is None:
                    continue
                alias = fields[3]
            self.api_imports.setdefault(alias or fq.rsplit(".", 1)[-1], set()).add(fq)
        self.shadowed_api_names = set(re.findall(
            r"\b(?:class|interface|object|enum|record|typealias|fun|var|val)\s+(Cipher|SecretKeySpec|IvParameterSpec|GCMParameterSpec|Base64|Charset|StandardCharsets|Charsets|javax|android|java)\b"
            r"|(?<![\w.$<>\[\]])[\w.$<>\[\]]+\s+(Cipher|SecretKeySpec|IvParameterSpec|GCMParameterSpec|Base64|Charset|StandardCharsets|Charsets|javax|android|java)\s*(?=[=;,):])",
            self.masked,
        ))
        self.scopes = _build_java_scopes(self.masked)
        self.children: dict[int, list[int]] = {s.idx: [] for s in self.scopes}
        for s in self.scopes:
            if s.parent is not None:
                self.children[s.parent].append(s.idx)
        self.assigns_by_scope: dict[int, list[_JavaAssign]] = {s.idx: [] for s in self.scopes}
        self.mutated_fields_by_type: dict[int, set[str]] = {
            s.idx: set() for s in self.scopes if s.kind in ("type", "file")
        }
        self._extract_all_assignments()

    def api_bound(self, fq: str, *, qualified: bool) -> bool:
        # Without compiler bindings, a dotted root might be an imported value
        # or another project type. Accept only a proven explicit type import.
        if qualified:
            return False
        symbol = fq.rsplit(".", 1)[-1]
        if any(symbol in names for names in self.shadowed_api_names) or any(
            symbol in scope.params for scope in self.scopes
        ):
            return False
        if self.java_inheritance_unverified or self.has_java_static_imports:
            return False
        root = re.escape(symbol)
        if re.search(rf",\s*{root}\s*(?=[=;,):\[])", self.masked):
            return False
        return self.api_imports.get(symbol) == {fq}

    def kotlin_bytes_intrinsic(self, name: str) -> bool:
        allowed = {f"kotlin.text.{name}", f"kotlin.{name}"}
        if not self.api_imports.get(name, set()).issubset(allowed):
            return False
        token = re.escape(name)
        return re.search(
            rf"\b(?:fun|val|var|object|class|typealias)\s+(?:[\w.<>?]+\.)?{token}(?![\w$])",
            self.masked,
        ) is None

    def scope_at(self, pos: int) -> int:
        best = 0
        for s in self.scopes[1:]:
            if s.open_idx < pos < s.close_idx:
                best = s.idx
        return best

    def enclosing_method(self, scope_idx: int) -> int | None:
        cur: int | None = scope_idx
        while cur is not None:
            if self.scopes[cur].kind == "method":
                return cur
            if self.scopes[cur].kind in {"type", "opaque"}:
                return None
            if self.scopes[cur].kind == "file":
                return 0
            cur = self.scopes[cur].parent
        return None

    def enclosing_type(self, scope_idx: int) -> int | None:
        cur: int | None = scope_idx
        while cur is not None:
            if self.scopes[cur].kind == "type":
                return cur
            cur = self.scopes[cur].parent
        return None

    def is_ancestor(self, anc: int, desc: int) -> bool:
        cur: int | None = desc
        while cur is not None:
            if cur == anc:
                return True
            cur = self.scopes[cur].parent
        return False

    def _direct_ranges(self, scope_idx: int) -> list[tuple[int, int]]:
        s = self.scopes[scope_idx]
        lo = s.open_idx + 1 if scope_idx > 0 else 0
        hi = s.close_idx
        ranges: list[tuple[int, int]] = []
        cur = lo
        for child_idx in self.children[scope_idx]:
            cs = self.scopes[child_idx]
            if cs.open_idx > cur:
                ranges.append((cur, cs.open_idx))
            cur = max(cur, cs.close_idx + 1)
        if cur < hi:
            ranges.append((cur, hi))
        return ranges

    def _extract_all_assignments(self) -> None:
        for s in self.scopes:
            for r_start, r_end in self._direct_ranges(s.idx):
                self._extract_assignments_in_range(s.idx, r_start, r_end)

        # 追踪方法/控制块内对外层字段/顶层变量的改写（this.field = ... 或未在同方法声明过的裸赋值）。
        for s in self.scopes:
            if s.kind != "method":
                continue
            owner_type = self.enclosing_type(s.idx)
            owner_container = owner_type if owner_type is not None else 0
            local_decls: set[str] = set(s.params)
            method_assigns: list[_JavaAssign] = []
            stack = [s.idx]
            while stack:
                cur = stack.pop()
                local_decls.update(self.scopes[cur].params)
                for a in self.assigns_by_scope[cur]:
                    method_assigns.append(a)
                    if not a.is_this_field and not a.is_bare_reassign and not a.is_mutation:
                        local_decls.add(a.var)
                for child in self.children[cur]:
                    if self.scopes[child].kind == "control":
                        stack.append(child)
            for a in method_assigns:
                if a.is_this_field and owner_type is not None:
                    self.mutated_fields_by_type[owner_type].add(a.var)
                elif a.is_bare_reassign and a.var not in local_decls:
                    self.mutated_fields_by_type[owner_container].add(a.var)

    def _extract_assignments_in_range(
        self, scope_idx: int, r_start: int, r_end: int
    ) -> None:
        masked = self.masked
        d_p = d_b = d_c = 0
        stmt_start = r_start
        last_token = r_start - 1
        i = r_start
        while i < r_end:
            ch = masked[i]
            if not ch.isspace():
                last_token = i
            if ch == "(":
                d_p += 1
            elif ch == ")":
                d_p = max(0, d_p - 1)
            elif ch == "[":
                d_b += 1
            elif ch == "]":
                d_b = max(0, d_b - 1)
            elif ch == "{":
                d_c += 1
            elif ch == "}":
                d_c = max(0, d_c - 1)
            elif d_p == 0 and d_b == 0 and d_c == 0:
                if ch in (";", ","):
                    stmt_start = i + 1
                elif ch == "\n" and self.is_kotlin:
                    if last_token >= stmt_start and masked[last_token] not in "=+.,?:([{":
                        if i - stmt_start <= 4096 and not _JAVA_CONTROL_HEADER_RE.search(masked, stmt_start, i):
                            stmt_start = i + 1
                elif ch == "=":
                    nxt = masked[i + 1] if i + 1 < r_end else ""
                    prv = masked[i - 1] if i > r_start else ""
                    if nxt in ("=", ">"):
                        i += 2
                        continue
                    if prv in ("!", "<", ">"):
                        i += 1
                        continue
                    # 复合赋值（+=, -=, ...）：记录为 mutation，阻断旧常量误用。
                    if i - stmt_start > 512:
                        self.assignment_index_complete = False
                        return  # A skipped declaration or mutation invalidates the whole source.
                    if prv in ("+", "-", "*", "/", "%", "&", "|", "^"):
                        lhs = masked[stmt_start : i - 1]
                        mc = _JAVA_COMPOUND_LHS_RE.search(lhs)
                        if mc and mc.group("var") not in _JAVA_KEYWORDS:
                            self.assigns_by_scope[scope_idx].append(
                                _JavaAssign(
                                    var=mc.group("var"),
                                    pos=i,
                                    scope_idx=scope_idx,
                                    rhs_start=i + 1,
                                    rhs_end=i + 1,
                                    is_mutation=True,
                                    is_bare_reassign=not bool(mc.group("this")),
                                    is_this_field=bool(mc.group("this")),
                                )
                            )
                        rhs_end = _scan_rhs_end(masked, i + 1, r_end, is_kotlin=self.is_kotlin)
                        stmt_start = rhs_end + 1
                        i = rhs_end
                        continue

                    lhs_with_eq = masked[stmt_start : i + 1]
                    if re.search(r"\bfun\b", lhs_with_eq):
                        rhs_end = _scan_rhs_end(masked, i + 1, r_end, is_kotlin=self.is_kotlin)
                        stmt_start = rhs_end + 1
                        i = rhs_end
                        continue

                    rhs_end = _scan_rhs_end(masked, i + 1, r_end, is_kotlin=self.is_kotlin)
                    rhs_s, rhs_e = _trim_span(masked, i + 1, rhs_end)
                    conditional = bool(_JAVA_CONTROL_HEADER_RE.search(lhs_with_eq)) or bool(re.search(
                        r"\b[A-Za-z_$][\w$]*\s*:\s*(?:if|else|for|while|do|switch|try)\b", lhs_with_eq,
                    ))
                    m_this = _JAVA_THIS_LHS_RE.search(lhs_with_eq)
                    if m_this and m_this.group("var") not in _JAVA_KEYWORDS:
                        self.assigns_by_scope[scope_idx].append(
                            _JavaAssign(
                                var=m_this.group("var"),
                                pos=i,
                                scope_idx=scope_idx,
                                rhs_start=rhs_s,
                                rhs_end=rhs_e,
                                is_mutation=conditional,
                                is_this_field=True,
                            )
                        )
                    else:
                        m_lhs = _JAVA_LHS_ASSIGN_RE.search(lhs_with_eq)
                        if m_lhs and m_lhs.group("var") not in _JAVA_KEYWORDS:
                            var_name = m_lhs.group("var")
                            is_bare = bool(_JAVA_BARE_LHS_RE.search(lhs_with_eq))
                            self.assigns_by_scope[scope_idx].append(
                                _JavaAssign(
                                    var=var_name,
                                    pos=i,
                                    scope_idx=scope_idx,
                                    rhs_start=rhs_s,
                                    rhs_end=rhs_e,
                                    is_mutation=conditional,
                                    is_bare_reassign=is_bare,
                                )
                            )
                    stmt_start = rhs_end + 1
                    i = rhs_end
                    continue
            i += 1

    def _charge_resolution(self, cost: int) -> bool:
        if cost > self.resolve_work_remaining:
            self.resolve_work_remaining = 0
            return False
        self.resolve_work_remaining -= cost
        return True

    def _collect_method_assigns(self, method_idx: int, var_name: str) -> list[_JavaAssign]:
        out: list[_JavaAssign] = []
        stack = [method_idx]
        while stack:
            cur = stack.pop()
            for a in self.assigns_by_scope[cur]:
                if a.var == var_name and not a.is_this_field:
                    out.append(a)
            for child in self.children[cur]:
                if self.scopes[child].kind == "control":
                    stack.append(child)
        out.sort(key=lambda a: a.pos)
        return out

    def resolve_var(
        self,
        var_name: str,
        at_pos: int,
        scope_idx: int,
        *,
        owner_filter: str | None = None,
        same_method_only: bool = False,
    ) -> tuple[int, int, int, int] | None:
        """按词法作用域保守解析变量绑定，返回 (rhs_start, rhs_end, rhs_scope, assign_pos)。"""
        if self.has_unmodeled_control or var_name in _JAVA_KEYWORDS or not self._charge_resolution(max(1, len(self.masked))):
            return None
        enclosing: int | None = scope_idx
        while enclosing is not None:
            if self.scopes[enclosing].is_loop:
                return None  # No static assertion across unmodeled loop back edges.
            enclosing = self.scopes[enclosing].parent

        # 1) 先查方法及控制块内局部绑定（除非显式限定 this. / EnclosingType.）。
        method_idx = self.enclosing_method(scope_idx)
        if owner_filter is None and method_idx is not None:
            # 检查从 scope_idx 到 method_idx 的形参遮蔽。
            cur: int | None = scope_idx
            while cur is not None:
                if var_name in self.scopes[cur].params:
                    return None
                if cur == method_idx:
                    break
                cur = self.scopes[cur].parent

            assigns = self._collect_method_assigns(method_idx, var_name)
            if assigns:
                # 若循环内存在 at_pos 之后的改写，判为循环携带歧义。
                for a in assigns:
                    if a.pos >= at_pos and self.scopes[a.scope_idx].is_loop:
                        if self.is_ancestor(a.scope_idx, scope_idx):
                            return None
                prior = [a for a in assigns if a.pos < at_pos]
                if prior:
                    direct = [a for a in prior if self.is_ancestor(a.scope_idx, scope_idx)]
                    if not direct:
                        # 只在分支里赋过值，控制流不确定。
                        return None
                    chosen = direct[-1]
                    if self.is_kotlin:
                        # Trailing closures can mutate captured variables after
                        # any apparent lexical reaching assignment.
                        token_name = re.escape(var_name)
                        head = self.masked[max(0, chosen.pos - 512):chosen.pos]
                        if chosen.is_bare_reassign or not re.search(
                            rf"\bval\s+{token_name}(?:\s*:\s*[\w.$<>\[\]?]+)?\s*$", head,
                        ):
                            return None
                    if not any(not binding.is_bare_reassign and not binding.is_mutation for binding in direct):
                        # Only direct statements in the assignment's scope can prove a prior
                        # uninitialized local; a class field or nested declaration cannot.
                        local = re.compile(
                            rf"(?:^|;)\s*(?:final\s+)?[\w.$<>\[\]]+\s+{re.escape(var_name)}\s*;"
                        )
                        if self.is_kotlin or not any(
                            local.search(self.masked[lo:min(hi, chosen.pos)])
                            for lo, hi in self._direct_ranges(chosen.scope_idx) if lo < chosen.pos
                        ):
                            return None
                    if chosen.is_mutation:
                        return None
                    # 若 chosen 之后、at_pos 之前存在任意分支改写，判为歧义。
                    for a in prior:
                        if a.pos > chosen.pos:
                            return None
                    token = rf"(?<![\w$]){re.escape(var_name)}(?![\w$])"
                    write = rf"{token}\s*(?:(?:>>>|>>|<<|[+\-*/%&|^])?=(?!=)|\+\+|--)|(?:\+\+|--)\s*{token}"
                    if re.search(write, self.masked[chosen.rhs_start:at_pos]):
                        return None
                    return (chosen.rhs_start, chosen.rhs_end, chosen.scope_idx, chosen.pos)
            body = self.masked[self.scopes[method_idx].open_idx:at_pos]
            token = re.escape(var_name)
            if re.search(rf"(?<![\w.$<>\[\]])[\w.$<>\[\]]+\s+{token}\s*(?=[;=,)\[])", body):
                return None
            # Later declarators and assignments nested in expressions are not
            # indexed as reaching values. Either may shadow a class constant.
            if re.search(rf",\s*{token}\s*(?=[;=,\[])|(?<![\w$]){token}(?![\w$])\s*=(?!=)", body):
                return None

        if same_method_only:
            return None

        # 2) 向上查外层 type（含 companion object）及 file 顶层唯一静态绑定。
        cur_scope: int | None = scope_idx
        while cur_scope is not None:
            s = self.scopes[cur_scope]
            if s.kind in ("type", "file"):
                if owner_filter is not None and owner_filter not in ("this", "Companion"):
                    if s.kind != "type" or s.name != owner_filter:
                        cur_scope = s.parent
                        continue
                if owner_filter == "this" and s.kind != "type":
                    return None

                if var_name in self.mutated_fields_by_type.get(cur_scope, set()):
                    return None
                if not self.is_kotlin:
                    token = re.escape(var_name)
                    uninitialized = re.compile(rf"(?:^|[;{{}}])[^;{{}}\n]*[ \t]{token}[ \t]*;")
                    if any(uninitialized.search(self.masked[lo:hi]) for lo, hi in self._direct_ranges(cur_scope)):
                        return None

                hits = [
                    a
                    for a in self.assigns_by_scope[cur_scope]
                    if a.var == var_name and not a.is_this_field
                ]
                if s.kind == "type":
                    for child_idx in self.children[cur_scope]:
                        cs = self.scopes[child_idx]
                        if cs.kind == "type" and cs.is_companion:
                            if var_name in self.mutated_fields_by_type.get(child_idx, set()):
                                return None
                            hits.extend(
                                a
                                for a in self.assigns_by_scope[child_idx]
                                if a.var == var_name and not a.is_this_field
                            )
                if len(hits) == 1:
                    chosen = hits[0]
                    prefix = self.masked[max(0, chosen.pos - 512):chosen.pos]
                    decl = re.split(r"[;{}\n]", prefix)[-1]
                    qualifiers = r"\bconst\s+val\b" if self.is_kotlin else r"\bstatic\s+final\s+String\b|\bfinal\s+static\s+String\b"
                    if chosen.is_mutation or re.search(qualifiers, decl) is None:
                        return None
                    return (chosen.rhs_start, chosen.rhs_end, chosen.scope_idx, chosen.pos)
                if len(hits) > 1:
                    return None
                # No lexical outer lookup can prove absence of inherited members.
                return None
            cur_scope = s.parent
        return None

    def _resolve_ref_expr(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        *,
        same_method_only: bool = False,
    ) -> tuple[int, int, int, int] | None:
        raw = self.text[start:end].strip()
        if _IDENT_RE.fullmatch(raw) is not None:
            return self.resolve_var(raw, at_pos, scope_idx, same_method_only=same_method_only)
        mq = _QUALIFIED_FIELD_RE.fullmatch(raw)
        if mq is not None and not same_method_only:
            owner = mq.group("owner")
            if owner != "this":
                if self.is_kotlin or not self._charge_resolution(max(1, len(self.masked))):
                    return None
                scope: int | None = scope_idx
                while scope is not None:
                    item = self.scopes[scope]
                    if owner in item.params or any(binding.var == owner for binding in self.assigns_by_scope[scope]):
                        return None
                    scope = item.parent
                method = self.enclosing_method(scope_idx)
                if method is not None:
                    # A declaration without an initializer is not in the assignment index.
                    token = re.escape(owner)
                    if re.search(
                        rf"(?<![\w.$<>\[\]])[\w.$<>\[\]]+\s+{token}\s*(?=[;=,)\[])|,\s*{token}\s*(?=[;=\[])",
                        self.masked,
                    ):
                        return None
            return self.resolve_var(
                mq.group("var"),
                at_pos,
                scope_idx,
                owner_filter=owner,
                same_method_only=False,
            )
        return None

    def resolve_string(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int = 0,
        ast_depth: int = 0,
    ) -> str | None:
        remaining = 4096
        visits_left = 4096

        def resolve(
            start: int, end: int, scope_idx: int, at_pos: int, depth: int, ast_depth: int
        ) -> str | None:
            nonlocal remaining, visits_left
            if depth > _MAX_RESOLVE_DEPTH or ast_depth > _MAX_AST_DEPTH or visits_left == 0:
                return None
            visits_left -= 1
            if not self._charge_resolution(8 * max(1, end - start)):
                return None
            s, e = _unwrap_parens(self.masked, start, end)
            if s >= e:
                return None

            parts = _split_top_level(self.masked, s, e, "+")
            if parts is not None and len(parts) > 1:
                out: list[str] = []
                for ps, pe in parts:
                    piece = resolve(ps, pe, scope_idx, at_pos, depth, ast_depth + 1)
                    if piece is None:
                        return None
                    out.append(piece)
                return "".join(out)

            m_slice = self.masked[s:e]
            raw_slice = self.text[s:e]
            if self.is_kotlin and len(raw_slice) >= 6 and raw_slice.startswith('"""') and raw_slice.endswith('"""'):
                if '"""' in m_slice[3:-3]:
                    return None
            elif len(raw_slice) >= 2 and raw_slice[0] == '"' and raw_slice[-1] == '"':
                if '"' in m_slice[1:-1]:
                    return None
            else:
                ref = self._resolve_ref_expr(s, e, scope_idx, at_pos)
                if ref is None:
                    return None
                rs, re_, rscope, rpos = ref
                return resolve(rs, re_, rscope, rpos, depth + 1, ast_depth + 1)

            piece = _decode_string_literal(raw_slice, is_kotlin=self.is_kotlin)
            if piece is None or len(piece) > remaining:
                return None
            remaining -= len(piece)
            return piece

        return resolve(start, end, scope_idx, at_pos, depth, ast_depth)

    def resolve_int(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int = 0,
        ast_depth: int = 0,
    ) -> int | None:
        if depth > _MAX_RESOLVE_DEPTH or ast_depth > _MAX_AST_DEPTH:
            return None
        s, e = _unwrap_parens(self.masked, start, end)
        if s >= e:
            return None
        raw = self.text[s:e].strip()
        m = _INT_LITERAL_RE.fullmatch(raw) if len(raw) <= 128 else None
        if m is not None:
            hex_part = m.group("hex")
            dec_part = m.group("dec")
            if hex_part is not None:
                val = int(hex_part.replace("_", ""), 16)
            elif dec_part is not None:
                dec_part = dec_part.replace("_", "")
                if len(dec_part) > 1 and dec_part.startswith("0"):
                    return None
                val = int(dec_part, 10)
            else:
                return None
            return -val if m.group("sign") == "-" else val
        ref = self._resolve_ref_expr(s, e, scope_idx, at_pos)
        if ref is not None:
            rs, re_, rscope, rpos = ref
            return self.resolve_int(rs, re_, rscope, rpos, depth + 1, ast_depth + 1)
        return None

    def _resolve_byte_elem(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int,
        ast_depth: int,
    ) -> int | None:
        if not 0 < end - start <= 512 or not self._charge_resolution(end - start):
            return None
        s, e = _unwrap_parens(self.masked, start, end)
        if s >= e:
            return None
        m_cast = _JAVA_BYTE_CAST_RE.match(self.masked[s:e])
        if m_cast is not None:
            s += m_cast.end()
            s, e = _unwrap_parens(self.masked, s, e)
        m_to_byte = _KOTLIN_TO_BYTE_RE.search(self.masked, s, e) if self.is_kotlin else None
        if m_to_byte is not None:
            e = m_to_byte.start()
            s, e = _unwrap_parens(self.masked, s, e)
        val = self.resolve_int(s, e, scope_idx, at_pos, depth, ast_depth + 1)
        if val is None or not (-128 <= val <= 255):
            return None
        return val & 0xFF

    def resolve_charset(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int = 0,
        ast_depth: int = 0,
    ) -> str | None:
        if depth > _MAX_RESOLVE_DEPTH or ast_depth > _MAX_AST_DEPTH:
            return None
        s, e = _unwrap_parens(self.masked, start, end)
        if s >= e:
            return None

        # 1) 字符串字面量/常量（"UTF-8" / "US-ASCII" / ...）
        as_str = self.resolve_string(s, e, scope_idx, at_pos, depth, ast_depth + 1)
        if as_str is not None:
            return _JAVA_CHARSETS.get(as_str.lower())

        # 2) Charset.forName("UTF-8")
        m_slice = self.masked[s:e]
        m_for = _JAVA_CHARSET_FOR_NAME_RE.match(m_slice)
        if m_for is not None:
            if not self.api_bound("java.nio.charset.Charset", qualified=m_for.group("fqn") is not None):
                return None
            open_p = s + m_for.end() - 1
            close_p = _find_matching_delim(self.masked, open_p, "(", ")")
            if close_p is None or close_p != e - 1:
                return None
            args = _split_top_level(self.masked, open_p + 1, close_p, ",")
            if args is None or len(args) != 1:
                return None
            cs_name = self.resolve_string(
                args[0][0], args[0][1], scope_idx, at_pos, depth, ast_depth + 1
            )
            return _JAVA_CHARSETS.get(cs_name.lower()) if cs_name is not None else None

        # 3) StandardCharsets.UTF_8 / Charsets.UTF_8 等标准常量
        norm = ".".join(part.strip() for part in self.text[s:e].split("."))
        if norm in _JAVA_CHARSET_CONSTANTS:
            owner = norm.rsplit(".", 1)[0]
            if owner.endswith("StandardCharsets"):
                if not self.api_bound("java.nio.charset.StandardCharsets", qualified=owner.startswith("java.")):
                    return None
            elif not self.is_kotlin or not self.kotlin_bytes_intrinsic("Charsets"):
                return None
            return _JAVA_CHARSET_CONSTANTS[norm]

        # 4) 局部/静态变量引用
        ref = self._resolve_ref_expr(s, e, scope_idx, at_pos)
        if ref is not None:
            rs, re_, rscope, rpos = ref
            return self.resolve_charset(rs, re_, rscope, rpos, depth + 1, ast_depth + 1)
        return None

    def _resolve_android_b64_flags(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int = 0,
        ast_depth: int = 0,
    ) -> bool:
        if depth > _MAX_RESOLVE_DEPTH or ast_depth > _MAX_AST_DEPTH:
            return False
        s, e = _unwrap_parens(self.masked, start, end)
        if s >= e:
            return False
        norm = ".".join(piece.strip() for piece in self.text[s:e].split("."))
        if norm in _ANDROID_BASE64_STD_FLAGS:
            return norm.isdecimal() or self.api_bound("android.util.Base64", qualified=norm.startswith("android."))
        ref = self._resolve_ref_expr(s, e, scope_idx, at_pos)
        if ref is not None:
            rs, re_, rscope, rpos = ref
            return self._resolve_android_b64_flags(
                rs, re_, rscope, rpos, depth + 1, ast_depth + 1
            )
        return False

    def resolve_bytes(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int = 0,
        ast_depth: int = 0,
        *, allow_mutable_binding: bool = True,
    ) -> tuple[bytes, str, str] | None:
        """返回 (raw_bytes, encoding, encoded_value)；无法确定性还原时返回 None。"""
        if depth > _MAX_RESOLVE_DEPTH or ast_depth > _MAX_AST_DEPTH:
            return None
        s, e = _unwrap_parens(self.masked, start, end)
        if s >= e:
            return None
        m_slice = self.masked[s:e]

        # A) new byte[] { ... }
        m_arr = _JAVA_BYTE_ARRAY_NEW_RE.match(m_slice)
        if m_arr is not None:
            open_b = s + m_arr.end() - 1
            close_b = _find_matching_delim(self.masked, open_b, "{", "}")
            if close_b is None or close_b != e - 1:
                return None
            return self._parse_byte_elements(
                open_b + 1, close_b, scope_idx, at_pos, depth, ast_depth + 1
            )

        # B) 裸数组初始化器 { 1, 2, ... }
        if m_slice.startswith("{"):
            close_b = _find_matching_delim(self.masked, s, "{", "}")
            if close_b is not None and close_b == e - 1:
                return self._parse_byte_elements(
                    s + 1, close_b, scope_idx, at_pos, depth, ast_depth + 1
                )

        # D) android.util.Base64.decode(str, flags)
        m_ab64 = _ANDROID_BASE64_DECODE_RE.match(m_slice)
        if m_ab64 is not None:
            if not self.api_bound("android.util.Base64", qualified=m_ab64.group("fqn") is not None):
                return None
            open_p = s + m_ab64.end() - 1
            close_p = _find_matching_delim(self.masked, open_p, "(", ")")
            if close_p is None or close_p != e - 1:
                return None
            args = _split_top_level(self.masked, open_p + 1, close_p, ",")
            if args is None or len(args) != 2:
                return None
            if not self._resolve_android_b64_flags(
                args[1][0], args[1][1], scope_idx, at_pos, depth, ast_depth + 1
            ):
                return None
            b64_str = self.resolve_string(
                args[0][0], args[0][1], scope_idx, at_pos, depth, ast_depth + 1
            )
            if b64_str is None:
                return None
            cleaned = b64_str.replace("\r", "").replace("\n", "")
            raw = _strict_b64_decode(cleaned)
            return (raw, "base64", cleaned) if raw is not None else None

        # E) java.util.Base64.getDecoder().decode(str)
        m_jb64 = _JAVA_BASE64_DECODE_RE.match(m_slice)
        if m_jb64 is not None:
            if not self.api_bound("java.util.Base64", qualified=m_jb64.group("fqn") is not None):
                return None
            open_p = s + m_jb64.end() - 1
            close_p = _find_matching_delim(self.masked, open_p, "(", ")")
            if close_p is None or close_p != e - 1:
                return None
            args = _split_top_level(self.masked, open_p + 1, close_p, ",")
            if args is None or len(args) != 1:
                return None
            b64_str = self.resolve_string(
                args[0][0], args[0][1], scope_idx, at_pos, depth, ast_depth + 1
            )
            if b64_str is None or re.fullmatch(
                r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}(?:==)?|[A-Za-z0-9+/]{3}=?)?",
                b64_str,
            ) is None:
                return None
            raw = _strict_b64_decode(b64_str)
            return (raw, "base64", b64_str) if raw is not None else None

        # F) strExpr.getBytes(...) / strExpr.toByteArray(...) / strExpr.encodeToByteArray()
        if m_slice.endswith(")"):
            # 找到与末尾 ')' 配对的 '('。
            call_open = _find_matching_open_paren(self.masked, s, e - 1)
            if call_open is not None:
                before = self.masked[s:call_open]
                m_meth = _JAVA_BYTES_METHOD_RE.search(before)
                if m_meth is not None:
                    method_name = m_meth.group("method")
                    recv_end = s + m_meth.start()
                    args = _split_top_level(self.masked, call_open + 1, e - 1, ",")
                    if args is None:
                        return None
                    if method_name != "getBytes" or self.is_kotlin:
                        return None
                    if method_name == "encodeToByteArray":
                        if args:
                            return None
                        codec = "utf-8"
                    else:
                        if not args:
                            if method_name == "getBytes":
                                return None
                            codec = "utf-8"
                        elif len(args) == 1:
                            resolved_codec = self.resolve_charset(
                                args[0][0], args[0][1], scope_idx, at_pos, depth, ast_depth + 1
                            )
                            if resolved_codec is None:
                                return None
                            codec = resolved_codec
                        else:
                            return None
                    sval = self.resolve_string(
                        s, recv_end, scope_idx, at_pos, depth, ast_depth + 1
                    )
                    if sval is None:
                        return None
                    try:
                        raw = sval.encode(codec)
                    except UnicodeEncodeError:
                        return None
                    if not raw:
                        return None
                    if sval.isprintable() and raw == sval.encode("utf-8"):
                        return (raw, "utf8", sval)
                    return (raw, "hex", raw.hex())

        # G) 标识符 / 字段引用
        ref = self._resolve_ref_expr(s, e, scope_idx, at_pos)
        if ref is not None:
            if not allow_mutable_binding:
                return None  # Mutable array aliases require a reaching-use proof.
            rs, re_, rscope, rpos = ref
            if self.enclosing_method(rscope) is None:
                return None
            name = self.masked[s:e].rsplit(".", 1)[-1].strip()
            # Any intervening use of mutable bytes is unproven: element writes,
            # escape through an alias, and helper calls all invalidate this read.
            if re_ < s and re.search(rf"(?<![\w$]){re.escape(name)}(?![\w$])", self.masked[re_:s]):
                return None
            return self.resolve_bytes(rs, re_, rscope, rpos, depth + 1, ast_depth + 1, allow_mutable_binding=False)
        return None

    def _parse_byte_elements(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int,
        ast_depth: int,
    ) -> tuple[bytes, str, str] | None:
        elems = _split_top_level(self.masked, start, end, ",", allow_trailing_empty=True)
        if not elems:
            return None
        buf = bytearray()
        for es, ee in elems:
            b = self._resolve_byte_elem(es, ee, scope_idx, at_pos, depth, ast_depth)
            if b is None:
                return None
            buf.append(b)
        raw = bytes(buf)
        return (raw, "hex", raw.hex())

    def resolve_opmode(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int = 0,
        ast_depth: int = 0,
    ) -> str | None:
        if depth > _MAX_RESOLVE_DEPTH or ast_depth > _MAX_AST_DEPTH:
            return None
        s, e = _unwrap_parens(self.masked, start, end)
        if s >= e:
            return None
        norm = ".".join(piece.strip() for piece in self.text[s:e].split("."))
        if norm in _JAVA_VALID_OPMODES:
            if not self.api_bound("javax.crypto.Cipher", qualified=norm.startswith("javax.")):
                return None
            return norm
        ref = self._resolve_ref_expr(s, e, scope_idx, at_pos)
        if ref is not None:
            rs, re_, rscope, rpos = ref
            return self.resolve_opmode(rs, re_, rscope, rpos, depth + 1, ast_depth + 1)
        return None

    def resolve_key_spec(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int = 0,
        ast_depth: int = 0,
    ) -> tuple[bytes, str, str] | None:
        if depth > _MAX_RESOLVE_DEPTH or ast_depth > _MAX_AST_DEPTH:
            return None
        s, e = _unwrap_parens(self.masked, start, end)
        if s >= e:
            return None
        m = _JAVA_SECRET_KEY_SPEC_RE.match(self.masked[s:e])
        if m is not None:
            if not self.is_kotlin and m.group("new") is None:
                return None  # A same-named Java method is not a constructor.
            if not self.api_bound("javax.crypto.spec.SecretKeySpec", qualified=m.group("fqn") is not None):
                return None
            open_p = s + m.end() - 1
            close_p = _find_matching_delim(self.masked, open_p, "(", ")")
            if close_p is None or close_p != e - 1:
                return None
            args = _split_top_level(self.masked, open_p + 1, close_p, ",")
            if args is None:
                return None
            if len(args) == 2:
                algo = self.resolve_string(
                    args[1][0], args[1][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                if algo is None or algo.strip().upper() != "AES":
                    return None
                kb = self.resolve_bytes(
                    args[0][0], args[0][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                if kb is None or len(kb[0]) not in _VALID_AES_KEY_LENGTHS:
                    return None
                return kb
            if len(args) == 4:
                algo = self.resolve_string(
                    args[3][0], args[3][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                if algo is None or algo.strip().upper() != "AES":
                    return None
                kb = self.resolve_bytes(
                    args[0][0], args[0][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                off = self.resolve_int(
                    args[1][0], args[1][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                length = self.resolve_int(
                    args[2][0], args[2][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                if kb is None or off is None or length is None:
                    return None
                if off < 0 or length not in _VALID_AES_KEY_LENGTHS or off + length > len(kb[0]):
                    return None
                sliced = kb[0][off : off + length]
                return (sliced, "hex", sliced.hex())
            return None

        ref = self._resolve_ref_expr(s, e, scope_idx, at_pos)
        if ref is not None:
            rs, re_, rscope, rpos = ref
            return self.resolve_key_spec(rs, re_, rscope, rpos, depth + 1, ast_depth + 1)
        return None

    def resolve_iv_spec(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int = 0,
        ast_depth: int = 0,
    ) -> tuple[bytes, str, str] | None:
        if depth > _MAX_RESOLVE_DEPTH or ast_depth > _MAX_AST_DEPTH:
            return None
        s, e = _unwrap_parens(self.masked, start, end)
        if s >= e:
            return None
        m = _JAVA_IV_SPEC_RE.match(self.masked[s:e])
        if m is not None:
            if not self.is_kotlin and m.group("new") is None:
                return None  # A same-named Java method is not a constructor.
            if not self.api_bound("javax.crypto.spec.IvParameterSpec", qualified=m.group("fqn") is not None):
                return None
            open_p = s + m.end() - 1
            close_p = _find_matching_delim(self.masked, open_p, "(", ")")
            if close_p is None or close_p != e - 1:
                return None
            args = _split_top_level(self.masked, open_p + 1, close_p, ",")
            if args is None:
                return None
            if len(args) == 1:
                ib = self.resolve_bytes(
                    args[0][0], args[0][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                if ib is None or len(ib[0]) != 16:
                    return None
                return ib
            if len(args) == 3:
                ib = self.resolve_bytes(
                    args[0][0], args[0][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                off = self.resolve_int(
                    args[1][0], args[1][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                length = self.resolve_int(
                    args[2][0], args[2][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                if ib is None or off is None or length is None:
                    return None
                if off < 0 or length != 16 or off + length > len(ib[0]):
                    return None
                sliced = ib[0][off : off + length]
                return (sliced, "hex", sliced.hex())
            return None

        ref = self._resolve_ref_expr(s, e, scope_idx, at_pos)
        if ref is not None:
            rs, re_, rscope, rpos = ref
            return self.resolve_iv_spec(rs, re_, rscope, rpos, depth + 1, ast_depth + 1)
        return None

    def resolve_gcm_spec(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int = 0,
        ast_depth: int = 0,
    ) -> tuple[int, bytes, str, str] | None:
        if depth > _MAX_RESOLVE_DEPTH or ast_depth > _MAX_AST_DEPTH:
            return None
        s, e = _unwrap_parens(self.masked, start, end)
        if s >= e:
            return None
        m = _JAVA_GCM_SPEC_RE.match(self.masked[s:e])
        if m is not None:
            if not self.is_kotlin and m.group("new") is None:
                return None  # A same-named Java method is not a constructor.
            if not self.api_bound("javax.crypto.spec.GCMParameterSpec", qualified=m.group("fqn") is not None):
                return None
            open_p = s + m.end() - 1
            close_p = _find_matching_delim(self.masked, open_p, "(", ")")
            if close_p is None or close_p != e - 1:
                return None
            args = _split_top_level(self.masked, open_p + 1, close_p, ",")
            if args is None:
                return None
            if len(args) == 2:
                tag_bits = self.resolve_int(
                    args[0][0], args[0][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                if tag_bits is None or tag_bits not in _VALID_GCM_TAG_BITS:
                    return None
                ib = self.resolve_bytes(
                    args[1][0], args[1][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                if ib is None or not (8 <= len(ib[0]) <= 128):
                    return None
                return (tag_bits, ib[0], ib[1], ib[2])
            if len(args) == 4:
                tag_bits = self.resolve_int(
                    args[0][0], args[0][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                if tag_bits is None or tag_bits not in _VALID_GCM_TAG_BITS:
                    return None
                ib = self.resolve_bytes(
                    args[1][0], args[1][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                off = self.resolve_int(
                    args[2][0], args[2][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                length = self.resolve_int(
                    args[3][0], args[3][1], scope_idx, at_pos, depth, ast_depth + 1
                )
                if ib is None or off is None or length is None:
                    return None
                if off < 0 or not (8 <= length <= 128) or off + length > len(ib[0]):
                    return None
                sliced = ib[0][off : off + length]
                return (tag_bits, sliced, "hex", sliced.hex())
            return None

        ref = self._resolve_ref_expr(s, e, scope_idx, at_pos)
        if ref is not None:
            rs, re_, rscope, rpos = ref
            return self.resolve_gcm_spec(rs, re_, rscope, rpos, depth + 1, ast_depth + 1)
        return None

    def resolve_cipher_transformation(
        self,
        start: int,
        end: int,
        scope_idx: int,
        at_pos: int,
        depth: int = 0,
        ast_depth: int = 0,
    ) -> tuple[str, str] | None:
        if depth > _MAX_RESOLVE_DEPTH or ast_depth > _MAX_AST_DEPTH:
            return None
        s, e = _unwrap_parens(self.masked, start, end)
        if s >= e:
            return None
        m = _JAVA_CIPHER_GET_INSTANCE_RE.match(self.masked[s:e])
        if m is not None:
            if not self.api_bound("javax.crypto.Cipher", qualified=m.group("fqn") is not None):
                return None
            open_p = s + m.end() - 1
            close_p = _find_matching_delim(self.masked, open_p, "(", ")")
            if close_p is None or close_p != e - 1:
                return None
            args = _split_top_level(self.masked, open_p + 1, close_p, ",")
            if args is None or len(args) != 1:
                return None
            trans = self.resolve_string(
                args[0][0], args[0][1], scope_idx, at_pos, depth, ast_depth + 1
            )
            return _parse_java_aes_transformation(trans) if trans is not None else None

        ref = self._resolve_ref_expr(s, e, scope_idx, at_pos, same_method_only=True)
        if ref is not None:
            rs, re_, rscope, rpos = ref
            return self.resolve_cipher_transformation(
                rs, re_, rscope, rpos, depth + 1, ast_depth + 1
            )
        return None

    def gcm_operation_end(
        self, recv: str, start: int, limit: int, scope: int, *, allow_aad: bool = True,
    ) -> int | None:
        """Require a direct, unescaped receiver through the first finalization."""
        if limit < start or limit - start > 65_536:
            return None
        region = self.masked[start:limit]
        receiver = re.compile(rf"(?<![\w$]){re.escape(recv)}(?![\w$])")
        method = re.compile(r"\s*\.\s*(updateAAD|doFinal)\s*\(")
        for index, match in enumerate(receiver.finditer(region), start=1):
            if index > 129 or self.scope_at(start + match.start()) != scope:
                return None
            operation = method.match(region, match.end())
            previous = match.start() - 1
            while previous >= 0 and region[previous].isspace():
                previous -= 1
            if operation is None or (previous >= 0 and region[previous] == "."):
                return None
            tail = _find_matching_delim(region, operation.end() - 1, "(", ")")
            if tail is None:
                return None
            controls = self.masked[start:start + match.start()]
            if re.search(r"\b(?:if|else|for|while|when|switch|try|catch|finally|assert|throw)\b|->|\?|&&|\|\|", controls):
                return None
            if operation.group(1) == "doFinal":
                args = region[operation.end():tail].strip()
                simple_args = not args or re.fullmatch(r"[\w$]+(?:\s*,\s*[\w$]+)*", args)
                empty_java_bytes = not self.is_kotlin and re.fullmatch(r"new\s+byte\s*\[\s*0\s*\]", args)
                if receiver.search(args) or not (simple_args or empty_java_bytes):
                    return None
                return start + match.start()
            if not allow_aad:
                return None
        return None

    def resolve_gcm_aad(
        self,
        recv_var: str | None,
        init_end: int,
        init_scope: int,
        search_limit: int,
        *,
        bare_finalized: bool = False,
    ) -> tuple[bool, str | None]:
        """检查同作用域 init 后的 updateAAD(...) 调用。

        返回 ``(ok, aad_or_none)``：
        - 无 updateAAD 调用 → ``(True, None)``；
        - 全部 updateAAD 均为同控制路径上的静态 UTF-8 字面量 → ``(True, joined_str)``；
        - 任一 updateAAD 无法归属到指定接收者和 init 作用域，或参数为动态/非 UTF-8 → ``(False, None)``。
        """
        if recv_var is None:
            # A single verified apply initializer may be finalized by its
            # outer binding. Bare or escaped receiver operations are not inferred.
            return bare_finalized and not self.masked[init_end:search_limit].strip(" ;\t\r\n"), None
        operation_end = self.gcm_operation_end(recv_var, init_end, search_limit, init_scope)
        if operation_end is None:
            return False, None
        search_limit = operation_end
        aad_call = r"updateAAD\s*\("
        receiver = "" if recv_var is None else rf"{re.escape(recv_var)}\s*\.\s*"
        pat = re.compile(rf"(?P<recognized>(?<![.\w$]){receiver}{aad_call})|(?<![\w$]){aad_call}")

        # 若 recv_var 后续被重新赋值或再次 init，截断搜索区间。
        end_bound = search_limit
        if recv_var is not None:
            method_idx = self.enclosing_method(init_scope)
            if method_idx is not None:
                for a in self._collect_method_assigns(method_idx, recv_var):
                    if a.pos > init_end and a.pos < end_bound:
                        end_bound = a.pos
            next_init = re.search(
                rf"(?<![.\w$]){re.escape(recv_var)}\s*\.\s*init\s*\(",
                self.masked[init_end:end_bound],
            )
            if next_init is not None:
                end_bound = min(end_bound, init_end + next_init.start())

        aad_chunks: list[bytes] = []
        remaining_aad_bytes = 65_536
        lifecycle = self.masked[init_end:end_bound]
        previous_close = init_end - 1
        for occurrence, m in enumerate(pat.finditer(lifecycle), start=1):
            if occurrence > 128:
                return False, None
            call_start = init_end + m.start()
            if m.group("recognized") is None or call_start <= previous_close:
                return False, None
            preceding = call_start - 1
            while preceding >= 0 and self.masked[preceding].isspace():
                preceding -= 1
            if preceding >= 0 and self.masked[preceding] == ".":
                return False, None
            call_scope = self.scope_at(call_start)
            if call_scope != init_scope:
                return False, None
            relative_open = m.end() - 1
            relative_close = _find_matching_delim(lifecycle, relative_open, "(", ")")
            if relative_close is None:
                return False, None
            open_p = init_end + relative_open
            close_p = init_end + relative_close
            previous_close = close_p
            args = _split_top_level(self.masked, open_p + 1, close_p, ",")
            if args is None:
                return False, None
            if len(args) == 1:
                ab = self.resolve_bytes(args[0][0], args[0][1], call_scope, call_start)
                if ab is None:
                    return False, None
                chunk_size = len(ab[0])
                if chunk_size > remaining_aad_bytes:
                    return False, None
                remaining_aad_bytes -= chunk_size
                aad_chunks.append(ab[0])
            elif len(args) == 3:
                ab = self.resolve_bytes(args[0][0], args[0][1], call_scope, call_start)
                off = self.resolve_int(args[1][0], args[1][1], call_scope, call_start)
                length = self.resolve_int(args[2][0], args[2][1], call_scope, call_start)
                if ab is None or off is None or length is None:
                    return False, None
                if off < 0 or length < 0 or off + length > len(ab[0]):
                    return False, None
                if length > remaining_aad_bytes:
                    return False, None
                remaining_aad_bytes -= length
                aad_chunks.append(ab[0][off : off + length])
            else:
                return False, None

        if not aad_chunks:
            return True, None
        try:
            aad_text = b"".join(aad_chunks).decode("utf-8")
        except UnicodeDecodeError:
            return False, None
        return True, aad_text if aad_text else None


def _find_matching_open_paren(masked: str, lower_bound: int, close_idx: int) -> int | None:
    if close_idx < lower_bound or masked[close_idx] != ")":
        return None
    depth = 0
    i = close_idx
    while i >= lower_bound:
        ch = masked[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                return i
        i -= 1
    return None


def _parse_java_aes_transformation(trans: str) -> tuple[str, str] | None:
    """严格解析三段式 JCA AES transformation（AES/<ECB|CBC|GCM>/<padding>）。"""
    parts = [p.strip() for p in trans.split("/")]
    if len(parts) != 3:
        return None
    algo, mode, pad = parts
    if algo.upper() != "AES":
        return None
    mode_up = mode.upper()
    if mode_up not in _JAVA_AES_MODES:
        return None
    pad_low = pad.lower()
    if mode_up == "GCM":
        if pad_low != "nopadding":
            return None
        return ("GCM", "NoPadding")
    norm_pad = _JAVA_NON_GCM_PADDINGS.get(pad_low)
    if norm_pad is None:
        return None
    return (mode_up, norm_pad)


def _build_java_candidate(
    idx: _JavaFileIndex,
    *,
    mode: str,
    padding: str,
    init_args: list[tuple[int, int]],
    init_pos: int,
    init_end: int,
    init_scope: int,
    aad_recv: str | None,
    aad_limit: int,
    path: str,
    bare_finalized: bool = False,
    evidence_source: str,
    snippet_max: int,
) -> _RecipeCandidate | None:
    expected_argc = 2 if mode == "ECB" else 3
    if len(init_args) != expected_argc:
        return None

    opmode = idx.resolve_opmode(init_args[0][0], init_args[0][1], init_scope, init_pos)
    if opmode is None:
        return None

    key_info = idx.resolve_key_spec(init_args[1][0], init_args[1][1], init_scope, init_pos)
    if key_info is None:
        return None
    key_bytes, key_encoding, key_value = key_info

    iv_derive = "none"
    iv_value: str | None = None
    iv_encoding: str | None = None
    iv_bytes = b""
    gcm_tag_bits = 128
    aad: str | None = None

    if mode == "CBC":
        iv_info = idx.resolve_iv_spec(init_args[2][0], init_args[2][1], init_scope, init_pos)
        if iv_info is None:
            return None
        iv_bytes, iv_encoding, iv_value = iv_info
        iv_derive = "fixed"
    elif mode == "GCM":
        gcm_info = idx.resolve_gcm_spec(init_args[2][0], init_args[2][1], init_scope, init_pos)
        if gcm_info is None:
            return None
        gcm_tag_bits, iv_bytes, iv_encoding, iv_value = gcm_info
        iv_derive = "fixed"
        aad_ok, aad = idx.resolve_gcm_aad(
            aad_recv, init_end, init_scope, aad_limit, bare_finalized=bare_finalized,
        )
        if not aad_ok:
            return None

    iv_summary = "none" if mode == "ECB" else f"fixed {len(iv_bytes)}B {iv_encoding}"
    tag_summary = f", tag={gcm_tag_bits}b" if mode == "GCM" else ""
    aad_summary = ", aad=present" if aad is not None else ""
    safe_snippet = _short(
        f"javax.crypto.Cipher AES/{mode}/{padding} "
        f"({opmode}, key={len(key_bytes)}B {key_encoding}, iv={iv_summary}{tag_summary}{aad_summary})",
        snippet_max,
    )

    return _RecipeCandidate(
        algo="AES",
        mode=mode,
        padding=padding,
        key=key_value,
        key_encoding=key_encoding,
        iv_derive=iv_derive,
        iv_value=iv_value,
        iv_encoding=iv_encoding,
        gcm_tag_bits=gcm_tag_bits,
        aad=aad,
        payload_encoding="auto",
        origin="javax.crypto.Cipher",
        evidence_source=evidence_source,
        source=path,
        crypto_call_snippet=safe_snippet,
        call_offset=init_pos,
        opmode=opmode,
        key_bytes=key_bytes,
        iv_bytes=iv_bytes,
    )


def _extract_java_kotlin_recipes(
    text: str,
    path: str,
    *,
    is_kotlin: bool,
    evidence_source: str,
    snippet_max: int,
) -> list[_RecipeCandidate]:
    # Reject over-budget sources before indexing so structural proof always sees the full file.
    max_source_bytes = 128 * 1024
    if len(text) > max_source_bytes or len(text.encode("utf-8", errors="surrogatepass")) > max_source_bytes:
        return []

    # Raw counts conservatively include comments and literals.
    if sum(text.count(char) for char in "(){}[]") > 512 or text.count("=") > 128:
        return []
    if sum(text.count(name) for name in ("getInstance", "init", "updateAAD")) > 64:
        return []

    if is_kotlin and "${" in text:
        return []  # Template expressions require a separate lexer and binding proof.
    idx = _JavaFileIndex(text, is_kotlin=is_kotlin)
    if not idx.assignment_index_complete:
        return []
    if is_kotlin:
        if "`" in idx.masked or re.search(r"[(,]\s*\{|\bget\s*\(\s*\)\s*(?=[={])|\b(?:by|abstract|lateinit)\b", idx.masked):
            return []  # Escaped bindings, callbacks, or custom accessors are unmodeled.
        if any("." in declaration.partition("(")[0] or declaration.lstrip().startswith("<")
               for declaration in re.split(r"\bfun\b", idx.masked)[1:]):
            return []  # Unmodeled implicit receivers or generic overloads can shadow an import.
        for segment in re.split(r"[{};]", idx.masked):
            type_header = _JAVA_TYPE_HEADER_RE.search(segment)
            if type_header is not None and ":" in segment[type_header.end():]:
                return []  # Inherited bindings and primary-constructor properties are unmodeled.
    out: list[_RecipeCandidate] = []

    # 1) 标准形态：c = Cipher.getInstance(...); c.init(...)
    for m in _JAVA_INIT_CALL_RE.finditer(idx.masked):
        recv = m.group("recv")
        if recv in _JAVA_KEYWORDS:
            continue
        init_pos = m.start()
        prefix = idx.masked[max(0, init_pos - 512):init_pos].rstrip()
        if re.search(r"\b(?:if|else|when|for|while)\b", re.split(r"[;{}]", prefix)[-1]):
            continue
        if prefix.endswith(".") or (not prefix and init_pos >= 512):
            continue
        open_p = m.end() - 1
        close_p = _find_matching_delim(idx.masked, open_p, "(", ")")
        if close_p is None:
            continue
        init_scope = idx.scope_at(init_pos)
        method_idx = idx.enclosing_method(init_scope)
        if method_idx is None or (is_kotlin and init_scope != method_idx):
            continue
        ref = idx.resolve_var(recv, init_pos, init_scope, same_method_only=True)
        if ref is None:
            continue
        rs, re_, rscope, rpos = ref
        trans = idx.resolve_cipher_transformation(rs, re_, rscope, rpos)
        if trans is None:
            continue
        mode, padding = trans
        if mode == "GCM" and (
            _JAVA_CIPHER_GET_INSTANCE_RE.match(idx.masked[rs:re_].strip()) is None
            or re.search(rf"(?<![\w$]){re.escape(recv)}(?![\w$])", idx.masked[re_:init_pos]) is not None
        ):
            # Receiver use or escape before this initializer is not attributable.
            continue
        args = _split_top_level(idx.masked, open_p + 1, close_p, ",")
        if args is None:
            continue
        cand = _build_java_candidate(
            idx,
            mode=mode,
            padding=padding,
            init_args=args,
            init_pos=init_pos,
            init_end=close_p + 1,
            init_scope=init_scope,
            aad_recv=recv,
            aad_limit=idx.scopes[method_idx].close_idx,
            path=path,
            evidence_source=evidence_source,
            snippet_max=snippet_max,
        )
        if cand is not None:
            # The raw call-count cap above already bounds these observations.
            # The output cap is applied globally, after cross-file provenance is collected.
            out.append(cand)

    # Scope-function chains do not prove the initializer receiver.
    return out


_JAVA_API_SYMBOLS: frozenset[str] = frozenset(
    {
        "Cipher",
        "SecretKeySpec",
        "IvParameterSpec",
        "GCMParameterSpec",
        "Base64",
        "Charset",
        "StandardCharsets",
        "Charsets",
        "javax",
        "android",
        "java",
    }
)
_JAVA_SHADOWED_API_RE = re.compile(
    r"\b(?:class|interface|object|enum|record|typealias|fun|var|val)\s+(?:[\w.<>?]+\.)?"
    r"(Cipher|SecretKeySpec|IvParameterSpec|GCMParameterSpec|Base64|Charset|StandardCharsets|Charsets|javax|android|java)\b"
    r"|(?<![\w.$<>\[\]])[\w.$<>\[\]]+\s+"
    r"(Cipher|SecretKeySpec|IvParameterSpec|GCMParameterSpec|Base64|Charset|StandardCharsets|Charsets|javax|android|java)\s*(?=[=;,):])"
    r"|,\s*(Cipher|SecretKeySpec|IvParameterSpec|GCMParameterSpec|Base64|Charset|StandardCharsets|Charsets|javax|android|java)\s*(?=[=;,):\[])"
)
_JAVA_STATIC_FINAL_STRING_RE = re.compile(
    r"\b(?:static\s+final|final\s+static)\s+String\s+(?P<var>[A-Za-z_$][\w$]*)\s*=(?!=)"
)
_KOTLIN_CONST_VAL_RE = re.compile(
    r"\bconst\s+val\s+(?P<var>[A-Za-z_$][\w$]*)(?:\s*:\s*String)?\s*=(?!=)"
)


def _exceeds_whole_file_java_caps(text: str) -> bool:
    """判断单份 Java/Kotlin 源码是否超出全文直跑的 4 项安全上限。"""
    if (
        len(text) > _WHOLE_FILE_MAX_BYTES
        or len(text.encode("utf-8", errors="surrogatepass")) > _WHOLE_FILE_MAX_BYTES
    ):
        return True
    if sum(text.count(char) for char in "(){}[]") > _WHOLE_FILE_MAX_DELIMS:
        return True
    if text.count("=") > _WHOLE_FILE_MAX_ASSIGNS:
        return True
    if sum(text.count(name) for name in ("getInstance", "init", "updateAAD")) > _WHOLE_FILE_MAX_CALLS:
        return True
    return False


def _scope_header_start(masked: str, scopes: list[_JavaScope], scope_idx: int) -> int:
    """回溯作用域头起始偏移至前邻定界符（保留完整 extends/implements/enum 头）。"""
    scope = scopes[scope_idx]
    parent_idx = scope.parent if scope.parent is not None else 0
    parent_boundary = scopes[parent_idx].open_idx + (1 if parent_idx > 0 else 0)
    hdr_start = max(
        parent_boundary,
        *(masked.rfind(ch, parent_boundary, scope.open_idx) + 1 for ch in ";{}"),
    )
    while hdr_start < scope.open_idx and masked[hdr_start].isspace():
        hdr_start += 1
    return hdr_start


def _direct_ranges_for(
    scopes: list[_JavaScope], children: dict[int, list[int]], scope_idx: int
) -> list[tuple[int, int]]:
    s = scopes[scope_idx]
    lo = s.open_idx + 1 if scope_idx > 0 else 0
    hi = s.close_idx
    ranges: list[tuple[int, int]] = []
    cur = lo
    for child_idx in children[scope_idx]:
        cs = scopes[child_idx]
        if cs.open_idx > cur:
            ranges.append((cur, cs.open_idx))
        cur = max(cur, cs.close_idx + 1)
    if cur < hi:
        ranges.append((cur, hi))
    return ranges


def _method_header_start(
    masked: str, scopes: list[_JavaScope], scope_idx: int, *, is_kotlin: bool
) -> int:
    """回溯方法声明头起点；Kotlin 严格锚定至最后一条 fun 声明，避免夹带前邻无分号常量。"""
    hdr_start = _scope_header_start(masked, scopes, scope_idx)
    if not is_kotlin:
        return hdr_start
    scope = scopes[scope_idx]
    segment = masked[hdr_start : scope.open_idx]
    matches = list(
        re.finditer(
            r"(?:^|[;{}\n])\s*(?:(?:public|private|protected|internal|inline|suspend|override|open|final|tailrec|operator|infix)\s+)*fun\b",
            segment,
        )
    )
    if not matches:
        return hdr_start
    pos = hdr_start + matches[-1].start()
    while pos < scope.open_idx and masked[pos] in ";{}\r\n \t":
        pos += 1
    return pos


def _collect_safe_type_group_constants(
    text: str,
    full_masked: str,
    scopes: list[_JavaScope],
    children: dict[int, list[int]],
    owner_scope_idx: int,
    companion_indices: tuple[int, ...],
    *,
    is_kotlin: bool,
    decl_budget: list[int],
) -> tuple[list[tuple[str, str, str]], dict[int, list[tuple[str, str, str]]], bool]:
    """合并所在类型与其 companion object 联合查重，在全文校验无改写与无同名未初始化/可变字段。"""
    pattern = _KOTLIN_CONST_VAL_RE if is_kotlin else _JAVA_STATIC_FINAL_STRING_RE
    group_indices = (owner_scope_idx, *companion_indices)
    direct_by_scope = {s_idx: _direct_ranges_for(scopes, children, s_idx) for s_idx in group_indices}

    def _is_descendant_of_owner(scope_idx: int) -> bool:
        cur = scopes[scope_idx].parent
        while cur is not None:
            if cur == owner_scope_idx:
                return True
            cur = scopes[cur].parent
        return False

    desc_type_indices = tuple(
        s.idx
        for s in scopes
        if s.kind == "type" and s.idx not in group_indices and _is_descendant_of_owner(s.idx)
    )
    for d_idx in desc_type_indices:
        direct_by_scope[d_idx] = _direct_ranges_for(scopes, children, d_idx)
    check_indices = (*group_indices, *desc_type_indices)

    raw_decls: list[tuple[int, str, int, int, str, str]] = []
    for s_idx in group_indices:
        for r_start, r_end in direct_by_scope[s_idx]:
            for match in pattern.finditer(full_masked, r_start, r_end):
                decl_budget[0] -= 1
                if decl_budget[0] < 0:
                    return [], {c_idx: [] for c_idx in companion_indices}, True
                var_name = match.group("var")
                if var_name in _JAVA_KEYWORDS:
                    continue
                stmt_start = max(
                    r_start,
                    *(full_masked.rfind(ch, r_start, match.start()) + 1 for ch in ";{}\n"),
                )
                if match.end() - stmt_start > 1024:
                    continue
                eq_pos = match.end() - 1
                rhs_limit = min(r_end, stmt_start + 1025)
                rhs_end = _scan_rhs_end(full_masked, eq_pos + 1, rhs_limit, is_kotlin=is_kotlin)
                stmt_end = rhs_end + (1 if not is_kotlin and rhs_end < r_end and full_masked[rhs_end] == ";" else 0)
                if stmt_end - stmt_start > 1024:
                    continue
                snippet = text[stmt_start:stmt_end].strip()
                if not is_kotlin and not snippet.endswith(";"):
                    continue
                raw_decls.append((s_idx, var_name, stmt_start, stmt_end, snippet, full_masked[stmt_start:stmt_end]))

    counts: dict[str, int] = {}
    for _, var_name, _, _, _, _ in raw_decls:
        counts[var_name] = counts.get(var_name, 0) + 1

    owner_safe: list[tuple[str, str, str]] = []
    comp_safe: dict[int, list[tuple[str, str, str]]] = {c_idx: [] for c_idx in companion_indices}
    for s_idx, var_name, decl_start, decl_end, snippet, masked_stmt in raw_decls:
        if counts.get(var_name, 0) != 1:
            continue
        tok = re.escape(var_name)
        # 拒绝同类型、companion 及任意后代嵌套类型中的同名未初始化/可变/非 const 遮蔽声明。
        conflict_decl = False
        if not is_kotlin:
            uninit_re = re.compile(rf"(?:^|[;{{}}])[^;{{}}\n]*[ \t]{tok}[ \t]*;")
            other_field_re = re.compile(rf"(?<![\w.$<>\[\]])[\w.$<>\[\]]+\s+{tok}\s*(?=[;=,\[])|,\s*{tok}\s*(?=[;=,\[])")
            for g_idx in check_indices:
                for lo, hi in direct_by_scope[g_idx]:
                    if uninit_re.search(full_masked[lo:hi]):
                        conflict_decl = True
                        break
                    for fm in other_field_re.finditer(full_masked, lo, hi):
                        if not (decl_start <= fm.start() < decl_end):
                            conflict_decl = True
                            break
                    if conflict_decl:
                        break
                if conflict_decl:
                    break
        else:
            kt_decl_re = re.compile(rf"\b(?:val|var)\s+{tok}(?![\w$])")
            for g_idx in check_indices:
                for lo, hi in direct_by_scope[g_idx]:
                    for fm in kt_decl_re.finditer(full_masked, lo, hi):
                        if not (decl_start <= fm.start() < decl_end):
                            conflict_decl = True
                            break
                    if conflict_decl:
                        break
                if conflict_decl:
                    break
        if conflict_decl:
            continue

        # 在全文（含兄弟类、嵌套类、带类型标注属性与伴生方法）校验该标识符不存在任何改写。
        write_re = re.compile(
            rf"(?<![\w$]){tok}(?![\w$])(?:\s*:\s*[\w.$<>\[\]?]+)?\s*(?:(?:>>>|>>|<<|[+\-*/%&|^])?=(?!=)|\+\+|--)"
            rf"|(?:\+\+|--)\s*(?<![\w$]){tok}(?![\w$])"
        )
        mutated = False
        for wm in write_re.finditer(full_masked):
            if not (decl_start <= wm.start() < decl_end):
                mutated = True
                break
        if mutated:
            continue
        entry = (var_name, snippet, masked_stmt)
        if s_idx == owner_scope_idx:
            owner_safe.append(entry)
        else:
            comp_safe[s_idx].append(entry)
    return owner_safe, comp_safe, False


def _select_referenced_constants(
    available: list[tuple[str, str, str]], method_masked: str
) -> tuple[list[str], bool]:
    """仅保留被目标方法体（或一跳引用链）引用的不可变常量；返回 (语句列表, 是否超限截断)。"""
    if not available:
        return [], False
    referenced: set[str] = set()
    for var_name, _, _ in available:
        if re.search(rf"(?<![\w$]){re.escape(var_name)}(?![\w$])", method_masked):
            referenced.add(var_name)
    if not referenced:
        return [], False
    truncated = len(referenced) > _MAX_SLICE_CONSTANTS
    # 一跳传递闭合：允许常量 A 引用同作用域常量 B（基于掩码文本，排除字符串字面量伪命中）。
    added = True
    while added:
        added = False
        for var_name, _, masked_stmt in available:
            if var_name not in referenced:
                continue
            for other_name, _, _ in available:
                if other_name not in referenced and re.search(
                    rf"(?<![\w$]){re.escape(other_name)}(?![\w$])", masked_stmt
                ):
                    if len(referenced) >= _MAX_SLICE_CONSTANTS:
                        truncated = True
                        break
                    referenced.add(other_name)
                    added = True
    selected = [stmt for var_name, stmt, _ in available if var_name in referenced]
    if len(selected) > _MAX_SLICE_CONSTANTS:
        truncated = True
        selected = selected[:_MAX_SLICE_CONSTANTS]
    return selected, truncated


def _extract_java_kotlin_recipes_sliced(
    text: str,
    path: str,
    *,
    is_kotlin: bool,
    evidence_source: str,
    snippet_max: int,
) -> list[_RecipeCandidate]:
    """大类（<=1 MiB 但超过全文直跑上限）按含 Cipher.init 方法有界切片提取，并回映原始偏移。"""
    if is_kotlin and "${" in text:
        return []
    full_masked = _mask_java_kotlin(text, is_kotlin=is_kotlin)
    if is_kotlin:
        if "`" in full_masked or re.search(
            r"[(,]\s*\{|\bget\s*\(\s*\)\s*(?=[={])|\b(?:by|abstract|lateinit)\b", full_masked
        ):
            return []
        if any(
            "." in decl.partition("(")[0] or decl.lstrip().startswith("<")
            for decl in re.split(r"\bfun\b", full_masked)[1:]
        ):
            return []
        for segment in re.split(r"[{};]", full_masked):
            type_header = _JAVA_TYPE_HEADER_RE.search(segment)
            if type_header is not None and ":" in segment[type_header.end() :]:
                return []
    elif re.search(r"\bimport\s+static\b", full_masked) is not None:
        # 与 _JavaFileIndex.api_bound 保持严格一致：Java 存在 static import 时拒绝所有未限定 JCA 绑定。
        return []
    if _JAVA_SHADOWED_API_RE.search(full_masked) is not None:
        return []

    scopes = _build_java_scopes(full_masked)
    if any(not _JAVA_API_SYMBOLS.isdisjoint(scope.params) for scope in scopes):
        # 全文任意作用域形参遮蔽 JCA 关键符号时 fail-closed，与 _JavaFileIndex.api_bound 一致。
        return []
    children: dict[int, list[int]] = {s.idx: [] for s in scopes}
    for s in scopes:
        if s.parent is not None:
            children[s.parent].append(s.idx)

    file_truncated = False

    # 收集顶层 package / import 语句作为切片共享头；若超限或出现无法单行还原的跨行 import 则 fail-closed 退出。
    header_lines: list[str] = []
    header_chars = 0
    for r_start, r_end in _direct_ranges_for(scopes, children, 0):
        if not is_kotlin:
            for match in re.finditer(r"\b(?:package|import)\b[^;{}]*;", full_masked[r_start:r_end]):
                raw_stmt = text[r_start + match.start() : r_start + match.end()]
                if "\n" in raw_stmt or "\r" in raw_stmt:
                    return []
                stmt = raw_stmt.strip() + "\n"
                if header_chars + len(stmt) > _MAX_SLICE_HEADER_CHARS:
                    _bump_cov("content_truncated")
                    return []
                header_lines.append(stmt)
                header_chars += len(stmt)
        else:
            for match in re.finditer(r"[^\r\n;]+", full_masked[r_start:r_end]):
                m_stmt = match.group(0).strip()
                if re.match(r"(?:package|import)\b", m_stmt):
                    stmt = text[r_start + match.start() : r_start + match.end()].strip() + "\n"
                    if header_chars + len(stmt) > _MAX_SLICE_HEADER_CHARS:
                        _bump_cov("content_truncated")
                        return []
                    header_lines.append(stmt)
                    header_chars += len(stmt)
    header_block = "".join(header_lines)
    if header_block and not header_block.endswith("\n"):
        header_block += "\n"

    # 筛选含 Cipher 且含 recv.init(...) 的顶层/类型直接方法（排除方法内嵌套类/局部 fun 与 opaque 祖先）；超上限记录覆盖缺口。
    def _has_nested_method(scope_idx: int) -> bool:
        stack = list(children[scope_idx])
        while stack:
            ch = stack.pop()
            if scopes[ch].kind == "method":
                return True
            if scopes[ch].kind == "control":
                stack.extend(children[ch])
        return False

    candidate_methods: list[_JavaScope] = []
    for scope in scopes:
        if scope.kind != "method":
            continue
        cur = scope.parent
        has_disallowed_ancestor = False
        while cur is not None:
            if cur != 0 and scopes[cur].kind != "type":
                has_disallowed_ancestor = True
                break
            cur = scopes[cur].parent
        if has_disallowed_ancestor:
            continue
        if is_kotlin and _has_nested_method(scope.idx):
            continue
        body_masked = full_masked[scope.open_idx : scope.close_idx + 1]
        if "Cipher" not in body_masked or _JAVA_INIT_CALL_RE.search(body_masked) is None:
            continue
        if len(candidate_methods) >= _MAX_METHOD_SLICES:
            file_truncated = True
            break
        candidate_methods.append(scope)

    if not candidate_methods:
        if file_truncated:
            _bump_cov("content_truncated")
        return []

    group_const_cache: dict[
        int, tuple[list[tuple[str, str, str]], dict[int, list[tuple[str, str, str]]], bool]
    ] = {}
    decl_budget = [_MAX_GROUP_DECLS]
    type_name_shadowed: dict[str, bool] = {}

    def _group_consts_for(
        owner_idx: int, comp_indices: tuple[int, ...]
    ) -> tuple[list[tuple[str, str, str]], dict[int, list[tuple[str, str, str]]], bool]:
        if owner_idx not in group_const_cache:
            group_const_cache[owner_idx] = _collect_safe_type_group_constants(
                text,
                full_masked,
                scopes,
                children,
                owner_idx,
                comp_indices,
                is_kotlin=is_kotlin,
                decl_budget=decl_budget,
            )
        return group_const_cache[owner_idx]

    out: list[_RecipeCandidate] = []
    for m_scope in candidate_methods:
        m_hdr_start = _method_header_start(full_masked, scopes, m_scope.idx, is_kotlin=is_kotlin)
        method_masked = full_masked[m_hdr_start : m_scope.close_idx + 1]
        method_src = text[m_hdr_start : m_scope.close_idx + 1]

        anc_types: list[_JavaScope] = []
        cur = m_scope.parent
        while cur is not None:
            if scopes[cur].kind == "type":
                anc_types.append(scopes[cur])
            cur = scopes[cur].parent
        anc_types.reverse()

        slice_parts: list[str] = [header_block]
        if is_kotlin:
            top_safe, _, top_group_trunc = _group_consts_for(0, ())
            if top_group_trunc:
                file_truncated = True
            top_consts, c_trunc = _select_referenced_constants(top_safe, method_masked)
            if c_trunc:
                file_truncated = True
            if top_consts:
                slice_parts.append("\n".join(top_consts) + "\n")

        for t_scope in anc_types:
            t_hdr_start = _scope_header_start(full_masked, scopes, t_scope.idx)
            slice_parts.append(text[t_hdr_start : t_scope.open_idx + 1] + "\n")
            if t_scope.name and not is_kotlin:
                is_shadowed = type_name_shadowed.get(t_scope.name)
                if is_shadowed is None:
                    tok = re.escape(t_scope.name)
                    is_shadowed = bool(
                        re.search(
                            rf"(?<![\w.$<>\[\]])[\w.$<>\[\]]+\s+{tok}\s*(?=[;=,)\[])|,\s*{tok}\s*(?=[;=\[])",
                            full_masked,
                        )
                    )
                    type_name_shadowed[t_scope.name] = is_shadowed
                if is_shadowed:
                    slice_parts.append(f"Object {t_scope.name};\n")
            comp_indices = tuple(
                child_idx
                for child_idx in children[t_scope.idx]
                if scopes[child_idx].kind == "type" and scopes[child_idx].is_companion
            )
            t_safe, comp_safe_map, group_trunc = _group_consts_for(t_scope.idx, comp_indices)
            if group_trunc:
                file_truncated = True
            t_consts, c_trunc = _select_referenced_constants(t_safe, method_masked)
            if c_trunc:
                file_truncated = True
            if t_consts:
                slice_parts.append("\n".join(t_consts) + "\n")
            for c_idx in comp_indices:
                c_consts, comp_trunc = _select_referenced_constants(comp_safe_map[c_idx], method_masked)
                if comp_trunc:
                    file_truncated = True
                if c_consts:
                    slice_parts.append("companion object {\n" + "\n".join(c_consts) + "\n}\n")

        method_slice_start = sum(len(part) for part in slice_parts)
        slice_parts.append(method_src + "\n")
        if anc_types:
            slice_parts.append("}\n" * len(anc_types))
        slice_text = "".join(slice_parts)

        if _exceeds_whole_file_java_caps(slice_text):
            file_truncated = True
            continue
        found = _extract_java_kotlin_recipes(
            slice_text,
            path,
            is_kotlin=is_kotlin,
            evidence_source=evidence_source,
            snippet_max=snippet_max,
        )
        for cand in found:
            rel = cand.call_offset - method_slice_start
            if not (0 <= rel < len(method_src)):
                continue
            mapped = m_hdr_start + rel
            if not (0 <= mapped < len(text)):
                continue
            cand.call_offset = mapped
            out.append(cand)
    if file_truncated:
        _bump_cov("content_truncated")
    return out

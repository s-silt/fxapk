"""自研马甲包 vs 正版应用被重打包——归属方向判别（P0：防把正版资产错归到样本运营方）。

为什么是 P0：两种形态下，样本里提取的接口 / 域名 / 构建路径的**归属方向完全相反**——
  - 自研马甲包 → 接口是样本运营方自建后端，可直接作调证线索；
  - 正版应用被重打包 → 接口是**被仿冒正版应用自己的**，直接列为线索会向无关企业发函（严重误伤）。
实测中曾把一个正版钱包类应用的 156 条接口错当成样本运营方资产，本分析器就是为堵住这个错。

已实证判据（真实语料，一个 100MB 级钱包类样本的两个发布件）：
  1. 签名形态：正版常见 META-INF/CERT.RSA 或厂商固定别名；重打包件是**随机 8 位大写字母**别名，
     且同一母包出现两个不同签名（9 个 DEX 大小逐一相同、.so 清单完全一致、证书指纹不同）→ 重签发布。
  2. 技术栈完整度：成熟商业应用具完整产品栈（RN + OpenCV + 银行卡识别 + SQLCipher 多族并存）；
     自研样本通常单一框架、功能单一（实测语料中自研样本全部 ≤1 族）。

★ 必须守住的边界（比检出更重要）：仅凭样本自身**只能确定「是否被重签名」，无法确定改了什么**。
要确定改动内容必须持官方同版本母包做逐文件差分。因此 Finding 措辞只到「疑似正版应用重打包，
其接口/域名不应直接作为调证线索」，绝不断言改动内容——这是有意克制，不是保守。

三态 verdict（不许二元塌缩）：
  - repack_suspected：随机重签别名 **且** 完整商业栈同时命中——单一信号都不足（随机别名也见于
    个别自研签名习惯；完整栈也可能是正主自己的正常发布件）；
  - self_built：无重打包信号 + 技术栈单薄 + 品牌缩写别名（唯一正向标记；调试证书**不算**——
    它对自研与重签正版同样常见，方向双向兼容，见 decide_verdict 的说明）；
  - unknown：其余一律不判——两个方向的误判都伤（重打包判成自研 → 误伤正版厂商；
    自研判成重打包 → 漏掉真线索），宁 unknown 不硬判。

与兄弟模块的分工：证书主体/有效期形态见 certificate.py；构建机路径分层见 build_provenance.py；
本模块只看「签名文件名形态 + 证书数量摘要 + 技术栈画像」这组归属方向判据。
纯静态；只读 zip 目录元数据（list_files / declared_size）、证书元数据与 dex 字符串池，
**不读任何文件内容**——IO 天然有界（dex 字符串池另有条数上限），绝不抛。
"""
from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fxapk.analyzers._common import (
    collect_dex_strings,
    collect_file_paths,
    collect_so_basenames,
)
from fxapk.core._rd8_repack import (
    MAX_RAW_PREFIX_SCAN as _RD8_MAX_PREFIX_SCAN,
    OFFICIAL_DIFF_DISCLAIMER as _RD8_OFFICIAL_DIFF_DISCLAIMER,
    PolicyIntegrityError,
    _VALID_PACKAGE_PREFIX_RE as _RD8_VALID_PREFIX_RE,
    evaluate_repack_isolation,
    load_default_policy,
    load_policy,
)
from fxapk.core.models import (
    AnalyzerResult,
    Confidence,
    Evidence,
    Finding,
    Severity,
)
from fxapk.core.registry import BaseAnalyzer

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 阈值（标定语料：真实样本；依据见各行注释）
# ---------------------------------------------------------------------------

_MAX_DEX_STRINGS = 1_000_000

#: 随机重签别名最短长度。标定：实测重打包件两个发布件的别名均为 8 位全大写随机串；语料中自研
#: 样本的别名（品牌缩写 / 词形）全部 ≤6 位。7 位留作缓冲带不判（宁 unknown 不误判）。
_RANDOM_ALIAS_MIN_LEN = 8
#: 品牌缩写别名长度带（2~6 位大写字母数字）。标定：语料自研样本别名 3~6 位，是国内自研应用
#: keystore 别名的常见形态（品牌/项目缩写）。
_SHORT_ALIAS_MAX_LEN = 6

#: 「完整商业栈」最少命中族数。标定：实测重打包件命中 4 族（RN+OpenCV+银行卡识别+SQLCipher），
#: 语料中全部自研样本 ≤1 族；取 3 在两者之间留 1 族余量。
_RICH_STACK_MIN_FAMILIES = 3
#: 「技术栈单薄」上限（自研方向判据之一，与上面的 3 之间同样留缓冲带：2 族不参与任何方向）。
_THIN_STACK_MAX_FAMILIES = 1

#: 版本化接口路径（/api/v<N>/... 多级带版本）计为「成熟产品命名规范」的最少去重条数。
#: ★弱信号：只进 meta / signals 供人工复核，**绝不参与 verdict**——加壳样本的 dex 字符串池
#: 只见壳、看不到业务串，据此判型会系统性偏差（壳内正版与壳内自研都显示为 0 条）。
_VERSIONED_API_MIN = 5
_MAX_API_PATHS = 200
_MAX_API_EXAMPLES = 5

_MAX_EVIDENCE = 6
#: content_profile 各清单上限：该画像供跨样本「同母包、不同签名」双胞胎比对（同 DEX 大小清单 +
#: 同 .so 清单 + 不同证书指纹 = 同源重签），超限部分只是重复噪声。
_MAX_PROFILE_DEX = 30
_MAX_PROFILE_SO = 80

VERDICT_SELF_BUILT = "self_built"
VERDICT_REPACK_SUSPECTED = "repack_suspected"
VERDICT_UNKNOWN = "unknown"

#: v1 签名块文件（META-INF 顶层 ``<别名>.RSA/DSA/EC``；别名即 keystore key alias，签名工具原样落名，
#: 故文件名形态直接暴露签名人的别名习惯）。
_SIG_FILE_RE = re.compile(r"^META-INF/([^/]+)\.(?:RSA|DSA|EC)$", re.IGNORECASE)

#: 常规 / 工具默认别名：CERT（apksigner / Android Studio 默认）；ANDROID / PLATFORM / TESTKEY /
#: MEDIA / SHARED（AOSP 平台与测试键）；SIGNAPK / RELEASE / UPLOAD（常见发布习惯名）。
#: 命中即既非随机、也不按品牌缩写计。
_CONVENTIONAL_ALIASES: frozenset[str] = frozenset(
    {"CERT", "ANDROID", "PLATFORM", "TESTKEY", "MEDIA", "SHARED", "SIGNAPK", "RELEASE", "UPLOAD"}
)

#: 包名中的通用段（TLD / 惯用前缀），不作品牌 token——否则 "APP"/"COM" 这类别名会被误认作品牌词。
_GENERIC_PKG_SEGMENTS: frozenset[str] = frozenset(
    {"com", "cn", "org", "net", "io", "co", "app", "www", "android", "mobi"}
)

#: 知名商业 SDK / 框架族 → .so basename 前缀（判定依据全部是公开、稳定的官方库名）：
#:   react_native：libhermes（Hermes JS 引擎）/ libjsi / libfbjni / libreactnativejni——RN 运行时组件；
#:   flutter：libflutter——Flutter 引擎；
#:   opencv：libopencv_java4 等——OpenCV 视觉库（前缀匹配吃掉版本后缀）；
#:   cardio：libcardioDecider / libcardioRecognizer——card.io 银行卡识别（商业收单场景专用）；
#:   sqlcipher：libsqlcipher——SQLCipher 加密数据库。
#: ★只收「产品级能力栈」：mmkv / bugly / marsxlog 等工具库自研样本同样大量使用，计入会把自研
#: 误推向 repack（正是本模块要防的误伤方向），故有意不收。
_COMMERCIAL_STACKS: dict[str, tuple[str, ...]] = {
    "react_native": ("libhermes", "libjsi", "libfbjni", "libreactnativejni"),
    "flutter": ("libflutter",),
    "opencv": ("libopencv",),
    "cardio": ("libcardiodecider", "libcardiorecognizer"),
    "sqlcipher": ("libsqlcipher",),
}

_RANDOM_ALIAS_RE = re.compile(r"[A-Z]{%d,}" % _RANDOM_ALIAS_MIN_LEN)
_SHORT_ALIAS_RE = re.compile(r"[A-Z][A-Z0-9]{1,%d}" % (_SHORT_ALIAS_MAX_LEN - 1))
_VERSIONED_API_RE = re.compile(r"/api/v\d+/[A-Za-z0-9_./\-]+")
_DEX_NAME_RE = re.compile(r"classes\d*\.dex")
_DEX_CLASS_DESC_RE = re.compile(
    r"\AL([A-Za-z_][A-Za-z0-9_]*(?:/[A-Za-z_][A-Za-z0-9_]*){1,15})/[A-Za-z0-9_$]+;\Z",
    re.ASCII,
)

#: 纯 ZIP 目录可见的已知加壳特征（绝不解压文件内容；用于保守判定 DEX 不可观测）。
_PACKER_SO_PREFIXES: tuple[str, ...] = (
    "libjiagu",
    "libdexprotect",
    "libsecexe",
    "libsecmain",
    "libshell",
    "libtup",
    "libexec",
    "libbaiduprotect",
    "libnesec",
    "libijmdetect",
    "libqihoo",
    "libkwscmm",
    "libapktoolplus_jiagu",
    "libprotectclass",
)
_PACKER_PATH_PREFIXES: tuple[str, ...] = (
    "assets/ijm_lib/",
    "assets/0oo00l111l1l",
    "assets/libjiagu",
    "assets/qihoo",
    "assets/bangcle",
    "assets/tosversion",
)
_KNOWN_SDK_PREFIXES: tuple[str, ...] = (
    "android.",
    "androidx.",
    "java.",
    "javax.",
    "dalvik.",
    "kotlin.",
    "kotlinx.",
    "com.google.",
    "com.android.",
    "com.facebook.",
    "io.flutter.",
    "org.opencv.",
    "net.sqlcipher.",
    "com.tencent.",
    "com.alipay.",
    "cn.jpush.",
    "io.agora.",
    "com.zego.",
    "okhttp3.",
    "okio.",
    "retrofit2.",
    "com.squareup.",
    "org.apache.",
    "org.json.",
    "com.umeng.",
    "com.igexin.",
    "com.huawei.",
    "com.xiaomi.",
    "io.card.",
)
_KNOWN_SDK_EXACT: frozenset[str] = frozenset(p.rstrip(".") for p in _KNOWN_SDK_PREFIXES)
_BRIDGE_HINT_TOKENS: frozenset[str] = frozenset({"jni", "native", "bridge", "hook"})


def _detect_hardened_from_paths(files: Sequence[str], so_map: Mapping[str, str]) -> bool:
    """从纯 ZIP 目录名检测已知加壳桩（零文件内容解压）。"""
    for base in so_map:
        low = base.lower()
        if any(low.startswith(pfx) for pfx in _PACKER_SO_PREFIXES):
            return True
    for raw_path in files:
        low_path = raw_path.replace("\\", "/").lower()
        if any(low_path.startswith(pfx) for pfx in _PACKER_PATH_PREFIXES):
            return True
    return False


def _is_known_sdk_prefix(prefix: str) -> bool:
    low = prefix.lower()
    return low in _KNOWN_SDK_EXACT or any(low.startswith(p) for p in _KNOWN_SDK_PREFIXES)


def _extract_prefix_tree_from_dex_strings(
    strings: Sequence[str],
    package_name: str,
) -> tuple[list[dict[str, Any]], bool]:
    """单遍从已有 DEX 字符串池提取有界包前缀统计（仅作分析员提示，绝不重扫 DEX）。"""
    pkg_tokens = _package_tokens(package_name)
    counts: dict[str, int] = {}
    depths: dict[str, int] = {}

    for s in strings:
        if len(s) < 5 or len(s) > 256 or s[0] != "L" or s[-1] != ";":
            continue
        m = _DEX_CLASS_DESC_RE.fullmatch(s)
        if m is None:
            continue
        raw_segs = m.group(1).split("/")
        norm_segs = raw_segs[:3]
        prefix = ".".join(norm_segs)
        if _RD8_VALID_PREFIX_RE.fullmatch(prefix) is None:
            continue
        counts[prefix] = counts.get(prefix, 0) + 1
        prev_d = depths.get(prefix)
        d = len(raw_segs)
        depths[prefix] = d if prev_d is None or d < prev_d else prev_d

    if not counts:
        return [], False

    truncated = len(counts) > _RD8_MAX_PREFIX_SCAN
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:_RD8_MAX_PREFIX_SCAN]
    entries: list[dict[str, Any]] = []
    for prefix, cls_count in ordered:
        segs = prefix.split(".")
        low_segs = [seg.lower() for seg in segs]
        matches_brand = bool(pkg_tokens and any(seg in pkg_tokens for seg in low_segs))
        matches_sdk = _is_known_sdk_prefix(prefix)
        is_obf = (
            not matches_brand
            and not matches_sdk
            and any(len(seg) <= 2 for seg in segs[1:] if seg)
        )
        has_bridge = any(
            seg in _BRIDGE_HINT_TOKENS or "jni" in seg or "native" in seg for seg in low_segs
        )
        entries.append(
            {
                "prefix": prefix,
                "class_count": cls_count,
                "depth": depths[prefix],
                "matches_manifest_brand": matches_brand,
                "matches_known_sdk": matches_sdk,
                "is_obfuscated_short": is_obf,
                "has_native_bridge_hint": has_bridge,
            }
        )
    return entries, truncated


# ---------------------------------------------------------------------------
# 纯函数（便于单测）
# ---------------------------------------------------------------------------


def _package_tokens(package_name: str) -> set[str]:
    """包名的品牌 token（小写；剔除 TLD / 通用段与超短段）。"""
    return {
        seg.lower()
        for seg in (package_name or "").split(".")
        if len(seg) >= 3 and seg.lower() not in _GENERIC_PKG_SEGMENTS
    }


def classify_sig_alias(alias: str, package_name: str) -> str:
    """签名块文件别名分类：conventional / package-brand / random-like / short-alias / neutral。

    ★ package-brand 检查先于 random-like：正版应用常以品牌词作别名，8+ 位大写品牌词形同随机串，
    但品牌词通常与包名段相关，据此豁免；豁免不掉的残余误报由「签名信号单独不定 verdict」兜底
    （见 :func:`decide_verdict`——随机别名必须与完整商业栈同时命中才判 repack）。
    """
    up = alias.upper()
    if up in _CONVENTIONAL_ALIASES:
        return "conventional"
    low = alias.lower()
    for token in _package_tokens(package_name):
        if low == token:
            return "package-brand"
        # 双向包含只在双方都够长时算（缩写别名 vs 完整品牌段，反向亦然）；短串包含太廉价会误豁免。
        if len(low) >= 4 and len(token) >= 4 and (low in token or token in low):
            return "package-brand"
    if _RANDOM_ALIAS_RE.fullmatch(alias):
        return "random-like"
    if _SHORT_ALIAS_RE.fullmatch(alias):
        return "short-alias"
    return "neutral"


def profile_stack(so_basenames: Iterable[str]) -> dict[str, list[str]]:
    """按 .so basename 前缀识别商业 SDK 族，返回 {族名: 命中的 basename 列表}。

    只用 zip 目录里的文件名、不读内容：框架 / SDK 的 .so 即使 DEX 被加壳也留在 lib/ 下原样可见，
    所以该画像对加壳样本仍然成立（这是它比 dex 串判据可靠的原因）。
    """
    hits: dict[str, list[str]] = {}
    bases = sorted({b.lower() for b in so_basenames if isinstance(b, str)})
    for family, stems in _COMMERCIAL_STACKS.items():
        matched = [b for b in bases if any(b.startswith(stem) for stem in stems)]
        if matched:
            hits[family] = matched
    return hits


def decide_verdict(
    *,
    has_random_alias: bool,
    has_short_alias: bool,
    family_count: int,
    has_debug_cert: bool,
) -> str:
    """三态判定（纯函数）。规则刻意保守：

    - repack_suspected 要求随机别名 **与** 完整商业栈同时命中：随机别名单独出现也见于自研签名
      习惯（语料中即有 8 位随机别名 + 单薄栈的样本），完整栈单独出现无法区分正主发布件；
    - self_built 要求「无随机别名 + 栈单薄 + 品牌缩写别名」——正向标记只此一个；
    - 其余一律 unknown。

    ★ 调试证书**不是**自研的正向标记，反而是判自研的**阻断项**。它只能证明"非原厂正式
      发布签名"，而这个性质对两个方向同样成立：自研批量打包常用 debug keystore，
      第三方拿 apktool 重签正版包更是默认落到 debug keystore。方向双向兼容的信号
      不能用来定方向。

      叠加一层可见性不对称使其更危险：别名只能从 v1 签名块（``META-INF/*.RSA|DSA|EC``）
      的文件名提取，而 v2/v3-only 签名的包**天然没有别名**——于是"无随机别名"对这类包
      恒成立，不是证据而是盲区。两者相乘，最常见的 `apktool + debug 重签` 工作流会被
      判成 self_built，进而提示"其接口/域名可按样本自有后端方向研判"，
      正是本模块开头声明要防住的归属反转。故 debug 证书在场时宁可 unknown。
    """
    if has_random_alias and family_count >= _RICH_STACK_MIN_FAMILIES:
        return VERDICT_REPACK_SUSPECTED
    if (
        not has_random_alias
        and not has_debug_cert
        and family_count <= _THIN_STACK_MAX_FAMILIES
        and has_short_alias
    ):
        return VERDICT_SELF_BUILT
    return VERDICT_UNKNOWN


# ---------------------------------------------------------------------------
# 分析器
# ---------------------------------------------------------------------------


class RepackIdentityAnalyzer(BaseAnalyzer):
    """判别自研马甲包 vs 正版应用被重打包，给出三态 verdict、有界前缀提示与命中明细。"""

    name: str = "repack_identity"
    meta_key_categories = {
        'dex_strings_truncated': 'coverage',
        'repack_identity': 'signal',
    }
    meta_keys = frozenset(meta_key_categories)
    requires: list[str] = ["apk"]  # Android 专属（签名形态 + .so 栈画像）

    def __init__(self, *, policy_path: Path | None = None) -> None:
        self._policy_path = policy_path

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        # 失败安全方向：任何一步塌了都保底 unknown 的 meta（不误导下游把缺数据当成已判型）。
        meta: dict[str, Any] = {
            "verdict": VERDICT_UNKNOWN,
            "signals": [],
            "signature": {},
            "stack": {"families": {}, "family_count": 0},
            "isolated_package_prefix_candidates": [],
            "prefix_isolation_status": "unavailable_prefix_scan",
            "official_diff_disclaimer": _RD8_OFFICIAL_DIFF_DISCLAIMER,
        }
        result.meta["repack_identity"] = meta
        try:
            files = collect_file_paths(ctx, self.name)
            try:
                package_name = getattr(ctx, "package_name", "") or ""
            except Exception:
                logger.debug("[%s] 读取包名失败，按空处理", self.name, exc_info=True)
                package_name = ""

            signature = self._signature_view(ctx, files)
            so_map = collect_so_basenames(ctx, self.name)
            stack_hits = profile_stack(so_map.keys())
            content_profile = self._content_profile(ctx, files, so_map)

            explicit_hardened = getattr(ctx, "is_hardened", None)
            is_hardened = (
                explicit_hardened
                if isinstance(explicit_hardened, bool)
                else _detect_hardened_from_paths(files, so_map)
            )
            dex_available = getattr(ctx, "dex_available", True) is not False
            is_dex_blind_env = is_hardened or (not dex_available)

            api_view, prefix_tree, prefix_truncated = self._api_and_prefix_view(
                ctx,
                result,
                package_name=package_name,
                is_dex_blind=is_dex_blind_env,
            )

            if not dex_available:
                dex_visibility = "unavailable"
            elif is_hardened:
                dex_visibility = "stub_only"
            elif result.meta.get("dex_strings_truncated"):
                dex_visibility = "partial"
            else:
                dex_visibility = "complete"

            rd8_meta = self._build_rd8_metadata(
                ctx,
                package_name=package_name,
                signature=signature,
                so_map=so_map,
                content_profile=content_profile,
                api_view=api_view,
                is_hardened=is_hardened,
                dex_visibility=dex_visibility,
                prefix_tree=prefix_tree,
                prefix_truncated=prefix_truncated,
            )
            rd8_out, rd8_block = self._run_rd8_policy(rd8_meta)

            legacy_verdict = decide_verdict(
                has_random_alias=bool(signature["random_aliases"]),
                has_short_alias=bool(signature["short_aliases"]),
                family_count=len(stack_hits),
                has_debug_cert=bool(signature["debug_cert"]),
            )
            verdict = legacy_verdict
            if legacy_verdict == VERDICT_SELF_BUILT and (
                is_dex_blind_env or result.meta.get("dex_strings_truncated")
            ):
                verdict = VERDICT_UNKNOWN

            signals = _build_signals(signature, stack_hits, api_view)
            if (
                verdict == VERDICT_UNKNOWN
                and rd8_meta.get("v2_v3_only") is True
                and rd8_out is not None
                and not is_dex_blind_env
                and rd8_out.get("verdict") == VERDICT_REPACK_SUSPECTED
            ):
                verdict = VERDICT_REPACK_SUSPECTED
                signals.append(
                    {
                        "id": "rd8-structural-repack",
                        "direction": "repack",
                        "detail": "未见 v1 签名块，RD8 静态特征提示疑似重打包",
                    }
                )

            prefix_candidates = (
                rd8_out["isolated_package_prefix_candidates"]
                if (rd8_out is not None and not is_dex_blind_env)
                else []
            )
            prefix_status = (
                "unavailable_dex_blind"
                if is_dex_blind_env
                else (
                    rd8_out["prefix_isolation_status"]
                    if rd8_out is not None
                    else "unavailable_prefix_scan"
                )
            )
            meta.update(
                {
                    "verdict": verdict,
                    "signals": signals,
                    "signature": signature,
                    "stack": {"families": stack_hits, "family_count": len(stack_hits)},
                    "api_paths": api_view,
                    "content_profile": content_profile,
                    "isolated_package_prefix_candidates": prefix_candidates,
                    "prefix_isolation_status": prefix_status,
                    "official_diff_disclaimer": _RD8_OFFICIAL_DIFF_DISCLAIMER,
                    "rd8_isolation": rd8_block,
                }
            )
            if verdict == VERDICT_REPACK_SUSPECTED:
                result.findings.append(self._repack_finding(signature, stack_hits, so_map))
            elif verdict == VERDICT_SELF_BUILT:
                result.findings.append(self._self_built_finding(signature, stack_hits))
            else:
                logger.info("[%s] 判据不足，verdict=unknown（明细见 meta.repack_identity）", self.name)
        except Exception:
            logger.exception("[%s] 判别失败，保底 verdict=unknown", self.name)
            result.error = "repack_identity 判别失败（已保底 unknown）"
        return result

    def _run_rd8_policy(
        self, rd8_meta: Mapping[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        try:
            policy = (
                load_policy(self._policy_path)
                if self._policy_path is not None
                else load_default_policy()
            )
        except PolicyIntegrityError as exc:
            logger.warning("[%s] RD8 策略校验失败，跳过有界前缀提示：%s", self.name, exc)
            return None, {
                "status": "unavailable",
                "reason": str(exc),
                "heuristic_role": "analyst_hint_only",
            }
        out = evaluate_repack_isolation(rd8_meta, policy)
        return out, {
            "status": "ok",
            "verdict": out["verdict"],
            "scores_bp": out["scores_bp"],
            "safety_gates": out["safety_gates"],
            "policy_artifact_sha256": out["policy_artifact_sha256"],
            "heuristic_role": "analyst_hint_only",
        }

    def _build_rd8_metadata(
        self,
        ctx: "AnalysisContext",
        *,
        package_name: str,
        signature: Mapping[str, Any],
        so_map: Mapping[str, str],
        content_profile: Mapping[str, Any],
        api_view: Mapping[str, Any],
        is_hardened: bool,
        dex_visibility: str,
        prefix_tree: list[dict[str, Any]] | None,
        prefix_truncated: bool,
    ) -> dict[str, Any]:
        dex_sizes = [
            entry[1]
            for entry in (content_profile.get("dex_sizes") or [])
            if isinstance(entry, list) and len(entry) >= 2 and isinstance(entry[1], int)
        ]
        sig_files = list(signature.get("sig_files") or [])
        cert_count = int(signature.get("cert_count") or 0)
        has_debug_cert = signature.get("debug_cert") if cert_count >= 1 else None
        raw_schemes: set[str] = set()
        try:
            for cert in ctx.certificates() or []:
                for sc in getattr(cert, "schemes", None) or []:
                    if isinstance(sc, str) and sc:
                        raw_schemes.add(sc.strip().lower())
        except Exception:
            logger.debug("[%s] 读取证书签名方案失败，按空处理", self.name, exc_info=True)
        v1_present = bool(sig_files) or ("v1" in raw_schemes)
        v2_v3_only = bool(
            cert_count >= 1
            and not sig_files
            and not v1_present
            and (
                not raw_schemes
                or "v2" in raw_schemes
                or "v3" in raw_schemes
                or "v4" in raw_schemes
            )
        )
        rd8_meta: dict[str, Any] = {
            "package_name": package_name,
            "sig_files": sig_files,
            "cert_count": cert_count,
            "cert_sha256s": list(signature.get("cert_sha256s") or []),
            "has_debug_cert": has_debug_cert,
            "v1_sig_present": v1_present,
            "v2_v3_only": v2_v3_only,
            "dex_count": len(content_profile.get("dex_sizes") or []),
            "dex_declared_sizes": dex_sizes,
            "so_basenames": sorted(so_map.keys()),
            "is_hardened": is_hardened,
            "dex_visibility": dex_visibility,
            "versioned_api_count": int(api_view.get("versioned_count") or 0),
            "package_prefix_tree": prefix_tree,
        }
        if prefix_truncated:
            rd8_meta["package_prefix_tree_truncated"] = True
        sample_sha = getattr(ctx, "sample_sha256", None)
        if isinstance(sample_sha, str) and sample_sha:
            rd8_meta["sample_sha256"] = sample_sha
        corpus_twin = getattr(ctx, "corpus_content_twin", None)
        if isinstance(corpus_twin, Mapping):
            rd8_meta["corpus_content_twin"] = dict(corpus_twin)
        return rd8_meta

    # ------------------------------------------------------------------
    # 数据视图
    # ------------------------------------------------------------------

    def _signature_view(self, ctx: "AnalysisContext", files: list[str]) -> dict:
        """签名形态视图：META-INF 签名块文件名分类 + 证书数量/摘要（证书信息用 ctx 现成接口）。"""
        try:
            pkg = getattr(ctx, "package_name", "") or ""
        except Exception:
            logger.debug("[%s] 读取包名失败，品牌 token 豁免不可用", self.name, exc_info=True)
            pkg = ""
        sig_files: list[str] = []
        alias_classes: dict[str, str] = {}
        for path in files:
            m = _SIG_FILE_RE.match(path.replace("\\", "/"))
            if m is None:
                continue
            sig_files.append(path)
            alias = m.group(1)
            alias_classes[alias] = classify_sig_alias(alias, pkg)

        try:
            certs = list(ctx.certificates() or [])
        except Exception:
            logger.exception("[%s] 读取证书失败，签名摘要仅据文件名", self.name)
            certs = []
        return {
            "sig_files": sorted(sig_files),
            "alias_classes": alias_classes,
            "random_aliases": sorted(a for a, c in alias_classes.items() if c == "random-like"),
            "short_aliases": sorted(a for a, c in alias_classes.items() if c == "short-alias"),
            "cert_count": len(certs),
            "cert_sha256s": [
                (getattr(c, "sha256", "") or "").strip() for c in certs
            ][:8],
            "debug_cert": any(getattr(c, "is_debug", False) for c in certs),
        }

    def _api_and_prefix_view(
        self,
        ctx: "AnalysisContext",
        result: AnalyzerResult,
        *,
        package_name: str,
        is_dex_blind: bool,
    ) -> tuple[dict[str, Any], list[dict[str, Any]] | None, bool]:
        """单遍扫描 DEX 字符串池：统计版本化接口路径，并在可见时提取有界包前缀统计。"""
        _ok, strings = collect_dex_strings(
            ctx, self.name, max_strings=_MAX_DEX_STRINGS, result=result
        )
        found: set[str] = set()
        for s in strings:
            if len(found) >= _MAX_API_PATHS:
                break
            if "/api/v" not in s:
                continue
            for m in _VERSIONED_API_RE.finditer(s):
                found.add(m.group(0))
                if len(found) >= _MAX_API_PATHS:
                    break
        api_view: dict[str, Any] = {
            "versioned_count": len(found),
            "examples": sorted(found)[:_MAX_API_EXAMPLES],
        }

        if is_dex_blind:
            return api_view, None, False

        explicit_tree = getattr(ctx, "package_prefix_tree", None)
        if isinstance(explicit_tree, Sequence) and not isinstance(explicit_tree, str | bytes):
            truncated = len(explicit_tree) > _RD8_MAX_PREFIX_SCAN
            bounded = [
                dict(item) for item in explicit_tree[:_RD8_MAX_PREFIX_SCAN]
                if isinstance(item, Mapping)
            ]
            return api_view, bounded, truncated

        prefix_tree, prefix_truncated = _extract_prefix_tree_from_dex_strings(
            strings, package_name
        )
        return api_view, prefix_tree, prefix_truncated

    def _content_profile(
        self, ctx: "AnalysisContext", files: list[str], so_map: dict[str, str]
    ) -> dict:
        """母包内容画像（纯 zip 目录元数据，不解压）：DEX 大小清单 + .so 清单。

        用途：跨样本反查「同母包、不同签名」双胞胎——实测两个重打包发布件 9 个 DEX 大小逐一
        相同、.so 清单完全一致、证书指纹不同，凭该画像 + cert_sha256s 即可在语料库里配对。
        """
        dex_sizes: list[list[object]] = []
        for path in files:
            if _DEX_NAME_RE.fullmatch(path) is None:
                continue
            try:
                size = ctx.declared_size(path)
            except Exception:
                logger.debug("[%s] 查 DEX 声明大小失败：%s", self.name, path, exc_info=True)
                size = None
            dex_sizes.append([path, size])
        # classes.dex, classes2.dex … classes10.dex 的自然序（先长度后字典序）。
        dex_sizes.sort(key=lambda kv: (len(str(kv[0])), str(kv[0])))
        return {
            "dex_sizes": dex_sizes[:_MAX_PROFILE_DEX],
            "so_count": len(so_map),
            "so_names": sorted(so_map.keys())[:_MAX_PROFILE_SO],
        }

    # ------------------------------------------------------------------
    # Finding
    # ------------------------------------------------------------------

    def _repack_finding(
        self, signature: dict, stack_hits: dict[str, list[str]], so_map: dict[str, str]
    ) -> Finding:
        aliases = "、".join(signature["random_aliases"][:4])
        families = "、".join(sorted(stack_hits)) or "未知"
        if aliases:
            lead_clause = (
                f"签名块文件名为随机大写别名（{aliases}），同时具备完整商业技术栈（{families}）——"
            )
        else:
            lead_clause = (
                f"未见 v1 签名块，RD8 静态特征提示疑似重打包（技术栈：{families}）——"
            )
        evidences = [
            Evidence(source="resource", location=p, snippet="签名块文件（随机大写重签别名）")
            for p in signature["sig_files"][:2]
        ]
        for family, bases in sorted(stack_hits.items()):
            evidences.append(
                Evidence(
                    source="native",
                    location=so_map.get(bases[0], bases[0]),
                    snippet=f"商业技术栈：{family}",
                )
            )
        return Finding(
            id="REPACK-IDENTITY-SUSPECTED",
            title="疑似正版应用重打包——接口/域名归属须先差分核实",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            category="signing",
            description=(
                f"{lead_clause}"
                "符合成熟商业应用被第三方重新签名发布的形态，而非从零自研。\n"
                "★ 本样本的接口/域名可能属于被仿冒的正版应用，作为调证线索前须与官方包差分核实；"
                "直接列为线索会把正版厂商的资产错误归属到样本运营方，向无关企业发函（严重误伤）。\n"
                "★ 边界：仅凭样本自身只能确定「被重签名」，无法确定重打包时改动了什么；"
                "确定改动内容必须取官方同版本母包做逐文件差分（DEX 大小清单 / .so 清单 / 证书对比）。"
            ),
            recommendation=(
                "① 从官方渠道获取同版本母包做逐文件差分，确认本样本相对母包的改动集；"
                "② 差分核实前，本样本提取的接口/域名按「疑似正版资产」隔离，不直接进线索清单；"
                "③ 用 meta.repack_identity.content_profile（DEX 大小 + .so 清单）与 cert_sha256s "
                "跨样本反查「同母包、不同签名」的其他发布件（同大小清单 + 不同证书指纹 = 同源重签）。"
            ),
            evidences=evidences[:_MAX_EVIDENCE],
        )

    def _self_built_finding(self, signature: dict, stack_hits: dict[str, list[str]]) -> Finding:
        # ★不把调试证书列为自研依据：它对自研与重签正版同样常见（decide_verdict 已将其
        #   改为阻断项，此处与之保持一致，免得措辞上仍把它框架成"自研的证据"）。
        markers: list[str] = []
        if signature["short_aliases"]:
            markers.append("品牌缩写式签名别名（" + "、".join(signature["short_aliases"][:3]) + "）")
        detail = "；".join(markers) or "无"
        evidences = [
            Evidence(source="resource", location=p, snippet="签名块文件（品牌缩写式别名）")
            for p in signature["sig_files"][:_MAX_EVIDENCE]
        ]
        return Finding(
            id="REPACK-IDENTITY-SELF-BUILT",
            title="签名与技术栈符合自研应用形态",
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            category="signing",
            description=(
                f"自研正向标记：{detail}；商业 SDK 族命中 {len(stack_hits)} 个、无重签名形态信号——"
                "符合单一框架、功能单一的自研应用形态。其接口/域名可按样本自有后端方向研判"
                "（仍须常规排除 CDN / 公共服务 / 第三方 SDK 端点）。\n"
                "★ 这是启发式倾向而非确证：若存在同名正版应用，仍应取官方包差分复核。"
            ),
            recommendation=(
                "按常规端点研判流程处理；以证书指纹（meta.repack_identity.signature.cert_sha256s）"
                "聚类同签名指纹的其他样本。"
            ),
            evidences=evidences,
        )


# ---------------------------------------------------------------------------
# signals 组装（命中明细：让复核者能回答「为什么是这个 verdict」）
# ---------------------------------------------------------------------------


def _build_signals(
    signature: dict, stack_hits: dict[str, list[str]], api_view: dict
) -> list[dict]:
    signals: list[dict] = []
    if signature["random_aliases"]:
        signals.append(
            {
                "id": "random-signature-alias",
                "direction": "repack",
                "detail": "、".join(signature["random_aliases"]),
            }
        )
    if len(signature["sig_files"]) >= 2:
        # 单包多签名块本身少见；只记录供人核，不参与 verdict（合法多 signer 存在）。
        signals.append(
            {
                "id": "multiple-signature-files",
                "direction": "neutral",
                "detail": "、".join(signature["sig_files"]),
            }
        )
    if len(stack_hits) >= _RICH_STACK_MIN_FAMILIES:
        signals.append(
            {
                "id": "rich-commercial-stack",
                "direction": "repack",
                "detail": "、".join(sorted(stack_hits)),
            }
        )
    if len(stack_hits) <= _THIN_STACK_MAX_FAMILIES:
        signals.append(
            {
                "id": "thin-commercial-stack",
                "direction": "self_built",
                "detail": f"{len(stack_hits)} family",
            }
        )
    if signature["short_aliases"]:
        signals.append(
            {
                "id": "short-brand-alias",
                "direction": "self_built",
                "detail": "、".join(signature["short_aliases"]),
            }
        )
    if signature["debug_cert"]:
        # direction=neutral：只证"非原厂正式发布签名"，自研批量打包与第三方重签正版都常见，
        # 不指向任何一方。记录供人核，但**不参与也不暗示**方向（见 decide_verdict）。
        signals.append(
            {
                "id": "debug-certificate",
                "direction": "neutral",
                "detail": "is_debug（仅证非原厂发布签名；自研与重签正版均常见，不指示归属方向）",
            }
        )
    if api_view.get("versioned_count", 0) >= _VERSIONED_API_MIN:
        # 弱信号：仅记录（加壳样本看不到业务串，缺席不说明什么），绝不参与 verdict。
        signals.append(
            {
                "id": "versioned-api-paths",
                "direction": "repack-weak",
                "detail": f"{api_view['versioned_count']} distinct",
            }
        )
    return signals

"""网络端点提取分析器 — 从 dex / 资源 / native / manifest 全量抽 URL / 域名 / IP。

职责（见设计文档 §4 endpoints 行）：
- 扫四路数据源：
    * dex   ：ctx.dex_strings()
    * resource：ctx.list_files() + read_file（.xml/.json/assets/res/raw 等文本，bytes latin-1 容错解码）
    * native：.so（read_file 后正则抽可见 ASCII 字符串）
    * manifest：ctx.manifest_xml
- 正则匹配 URL(https?://...)、裸域名、IPv4。
- 产 Endpoint(kind=url|domain|ip)，每个 Endpoint 带 evidences=[Evidence(source=..., location=...)]：
    * is_cleartext：URL 以 http:// 开头（明文）。
    * is_private  ：IP 为 RFC1918 / 127.0.0.0/8 / 0.0.0.0 / 169.254 / 局域网，或域名解析到这类字面（host 本身是私网 IP）。
- 同 value 去重合并（合并 evidences）。
- 过滤明显的 schema/命名空间噪音（xmlns / schemas.android.com / w3.org 等，规则来自 endpoints.yaml）。

约束：
- ★ 只产 Endpoint，**不产 DOMAIN/IP Lead** —— pipeline 富化后统一建（build_endpoint_leads）。
- 只依赖 AnalysisContext 公开接口，禁止 import androguard。
- 单点解析异常 try/except + logging，不让单条数据源/单个文件炸掉整个 analyze；不静默 pass。
- 全程 type hints。
"""

from __future__ import annotations

import bisect
import hashlib
import logging
import posixpath
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

from fxapk.config.discover import classify_dead_drop_url
from fxapk.core import infra, tld_policy
from fxapk.core._rd9_algo_domain import load_default_model as _load_rd9_model
from fxapk.core.tld_policy import BARE_STRICT_TLDS as _SAFE_BARE_TLDS
from fxapk.core.tld_policy import URL_HOST_TLDS as _COMMON_TLDS
from fxapk.core.models import AnalyzerResult, Confidence, Endpoint, Evidence, Finding, Severity
from fxapk.core.context import iter_dex_records
from fxapk.core.registry import BaseAnalyzer, load_rules
from fxapk.analyzers._common import EndpointCollector, ios_extensionless_text
from fxapk.core.textutil import as_str_list as _as_str_list
from fxapk.core.textutil import host_from_url as _host_from_url
from fxapk.core.textutil import host_is_private as _host_is_private
from fxapk.core.textutil import ip_in_noise_list as _ip_in_noise_list
from fxapk.core.textutil import ip_is_private as _ip_is_private
from fxapk.core.textutil import is_noise_bare_ip as _is_noise_bare_ip
from fxapk.core.textutil import parse_ip as _parse_ip
from fxapk.core.textutil import parse_ipv4 as _parse_ipv4
from fxapk.core.textutil import strip_url_tail as _strip_url_tail
from fxapk.core.textutil import truncate as _truncate
from fxapk.core.textutil import valid_url_host as _valid_url_host

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

_PLIST_VERSION_KEYS: frozenset[str] = frozenset({
    "cfbundleversion", "cfbundleshortversionstring", "minimumosversion",
    "dtplatformversion", "dtsdkversion", "dtsdkbuild", "dtxcode",
    "dtxcodebuild", "dtplatformbuild", "buildmachineosbuild",
    "cfbundleinfodictionaryversion", "lsminimumsystemversion",
    "osversion", "productversion", "fileversion", "payloadversion",
})
_APPLE_PLIST_PREFIXES: tuple[str, ...] = (
    "cfbundle", "uttype", "utimported", "utexported", "bgtask",
    "uiscene", "uiapplication", "uibackground", "uilaunch",
    "uisupported", "uidocument", "lsitem", "lsapplication",
    "lshandler", "ns", "wk", "dt", "inintents", "com.apple.",
)
_PLIST_ID_KEYS: frozenset[str] = frozenset({
    "aps-environment", "keychain-access-groups", "application-identifier",
    "payloadtype", "payloadscope", "payloaduuid", "payloadidentifier",
    "uuid", "topic", "teamidentifier", "appidname", "applicationidentifier",
})
_PLIST_ID_SUFFIXES: tuple[str, ...] = (
    "identifier", "identifiers", "contenttype", "contenttypes",
    "typename", "class", "classname", "delegateclass", "schemes",
    "urlname", "executable", "storyboardname", "nibfile",
    "iconfile", "iconfiles", "iconname",
)


_PLIST_IP_ONLY_KEYS: frozenset[str] = frozenset({
    "serveraddresses", "serveraddress", "dnsservers", "ipaddress", "ipaddresses",
})


def _blank_internet_shortcut_url(text: str, expected_url: str) -> str:
    """Replace the first extracted ``URL=`` line in ``[InternetShortcut]`` with equal-length spaces."""
    in_section = False
    done = False
    out: list[str] = []
    for line in text.splitlines(keepends=True):
        if not done:
            body = line.rstrip("\r\n")
            stripped = body.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                in_section = stripped[1:-1].strip().casefold() == "internetshortcut"
            elif in_section and "=" in stripped:
                key, val = stripped.split("=", 1)
                if key.strip().casefold() == "url":
                    done = True
                    if val.strip() == expected_url:
                        out.append((" " * len(body)) + line[len(body):])
                        continue
        out.append(line)
    return "".join(out)


def _blank_html_scripts(text: str) -> str:
    """Replace <script> element bodies with equal-length spaces using stdlib HTMLParser."""
    from html.parser import HTMLParser

    line_starts = [0]
    nl = text.find("\n")
    while nl >= 0:
        line_starts.append(nl + 1)
        nl = text.find("\n", nl + 1)
    chars = list(text)

    class _ScriptBlanker(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=False)
            self.in_script = False

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            if tag.lower() == "script":
                self.in_script = True

        def handle_endtag(self, tag: str) -> None:
            if tag.lower() == "script":
                self.in_script = False

        def handle_data(self, data: str) -> None:
            if self.in_script and data:
                line, col = self.getpos()
                if 1 <= line <= len(line_starts):
                    start = line_starts[line - 1] + col
                    end = min(start + len(data), len(chars))
                    for idx in range(start, end):
                        chars[idx] = " "

    parser = _ScriptBlanker()
    parser.feed(text)
    parser.close()
    return "".join(chars)


def _plist_bare_host_flags(prov: dict[str, object], loc: dict[str, object] | None) -> tuple[bool, bool, str]:
    """Return ``(allow_bare_ip, allow_bare_domain, leaf_key)`` for a decoded plist string."""
    from fxapk.analyzers._common import unescape_plist_path_segments

    ppath = str((loc or {}).get("plist_path") or "")
    segs = unescape_plist_path_segments(ppath)
    leaf = segs[-1] if segs else ""
    if prov.get("is_profile_payload") is True:
        return False, False, leaf
    allow_ip = leaf not in _PLIST_VERSION_KEYS
    allow_dom = leaf not in _PLIST_IP_ONLY_KEYS
    is_entitlement = (
        prov.get("kind") == "entitlements_plist"
        or str(prov.get("member") or "").lower().endswith(".entitlements")
        or "entitlements" in segs
    )
    if is_entitlement or leaf.endswith(_PLIST_ID_SUFFIXES) or any(seg in _PLIST_ID_KEYS for seg in segs):
        return False, False, leaf
    if "nsexceptiondomains" not in segs and any(seg.startswith(_APPLE_PLIST_PREFIXES) for seg in segs):
        return False, False, leaf
    return allow_ip, allow_dom, leaf


_RULES_NAME = "endpoints"

# DEX 字符串扫描上限：加固/大型样本字符串池可能很大，避免极端情况扫描过久。
# （注意：dex 字符串走 ctx.dex_strings() 独立通道，不经下面的文件级分块，故此限额与本次无关。）
_MAX_DEX_STRINGS = 1_000_000

#: 回环 IPv4 字面（127.0.0.0/8）——供回环占位启发式扫原文。宽松匹配 4 段，具体回环判定交 ipaddress。
# 前后都不接 [.数字]：``\b`` 会把 "127.2.3.4.5"（版本号 / 5 段串）里的前缀 "127.2.3.4" 误当回环 IP。
# 负向前后瞻确保匹配是**独立**的四段点分串，不是更长点分数字的一截。八位段值域由后续 ip_address 解析兜底。
_LOOPBACK_IPV4_RE = re.compile(r"(?<![\d.])127(?:\.\d{1,3}){3}(?![\d.])")

# 大文件分块扫描参数（替代旧的「截断到前 8MB」语义——反诈调证最忌漏端点/漏真 C2，
# 大 .so / 大资源后段的端点不能丢，故改为分块扫完整个文件）。
_SCAN_CHUNK_BYTES = 4 * 1024 * 1024  # 单块 4MB（解码 + 正则的工作集，内存可控）
# 块间重叠窗口：防 URL/域名/IP 跨块边界被切断。8KB 远超任何真实端点 token（域名 host <255、
# IPv4 ~21 字符、URL 的 host 部分必 <255），跨块的端点必在相邻某一块内完整出现；相对 4MB
# 块（0.2%）重复扫描开销可忽略。满足 spec「重叠 ≥ 最长可能匹配」。
_SCAN_OVERLAP_BYTES = 8 * 1024
# 触发分块的文件阈值：<= 此值直接整文件扫（小文件行为/性能与改前完全一致）。
_CHUNK_THRESHOLD_BYTES = _SCAN_CHUNK_BYTES
_CHUNK_EXTEND_MAX_BYTES = 64 * 1024
_CHUNK_HARD_DELIMS = frozenset((0x20, 0x09, 0x0A, 0x0D, 0x22, 0x27, 0x2C, 0x3B, 0x3C, 0x3E))

# native .so 内可见 ASCII 字符串的最小长度（短串多为噪音）。
_MIN_NATIVE_RUN = 6

# snippet 默认截断长度（规则可覆盖）。
_DEFAULT_SNIPPET_MAX = 300
# RD9 离线子域形态弱分类单次扫描上限（有界执行、仅处理报告内已有域名串）。
_MAX_ALGO_DOMAIN_SCREEN = 2000

# 内置兜底噪音（规则缺失/不全时仍能过滤最常见命名空间噪音）。
_FALLBACK_NOISE_HOSTS: tuple[str, ...] = (
    "schemas.android.com",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",
    "java.sun.com",
    "xmlpull.org",
    "apache.org",
    "github.com",
    "developer.android.com",
    "localhost",
)
_FALLBACK_NOISE_SUBSTRINGS: tuple[str, ...] = (
    "schemas.android.com/apk",
    "/apk/res/",
    "/apk/res-auto",
    "/2000/svg",
    "/2001/XMLSchema",
    "/1999/xhtml",
    "/1999/xlink",
    "www.w3.org/",
)
_FALLBACK_RESOURCE_EXTS: tuple[str, ...] = (
    ".xml",
    ".json",
    ".js",
    ".html",
    ".htm",
    ".properties",
    ".cfg",
    ".conf",
    ".ini",
    ".txt",
    ".yml",
    ".yaml",
)
_FALLBACK_RESOURCE_DIRS: tuple[str, ...] = ("assets/", "res/", "raw/")
# 噪音 IP 兜底（C4：公认占位/示例 + 本次实测版本号形态）。规则缺失时仍过滤。
_FALLBACK_NOISE_IPS: tuple[str, ...] = (
    "1.2.3.4", "0.0.0.0", "13.3.3.7", "2.1.5.1", "3.2.16.7",
)

# ---------------------------------------------------------------------------
# 正则
# ---------------------------------------------------------------------------

# URL：http/https + ws/wss/mqtt，主机部分到首个空白/引号/反引号/尖括号/中文等终止。
# ws/wss/mqtt 是实时 C2 主力通道（杀猪盘行情推送、远控指令、IM 长连接），不抓就漏整类后端。
_URL_RE = re.compile(
    r"""(?:https?|wss?|mqtts?)://(?:[^\s"'`<>()\[\]{}\\^|,;/?#@]+@)?(?:\[[^\s"'`<>()\[\]{}\\^|,;/]+\][^\s"'`<>()\[\]{}\\^|,;]*|\[[^\s"'`<>()\[\]{}\\^|,;]+|[^\s"'`<>()\[\]{}\\^|,;]+)""",
    re.IGNORECASE,
)

# IPv4（带可选端口）。后续用 ipaddress 复核合法性。
_IPV4_RE = re.compile(
    r"""(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(?![\w.])"""
)

# 裸域名：label.label(.label)*，TLD 为 2+ 字母。要求至少一个点，且不被 @ / 字母数字粘连。
_DOMAIN_RE = re.compile(
    r"""(?<![\w@./-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24})(?![\w.-])"""
)

# native .so 内可见 ASCII 串（含 URL/域名常见字符）。
_NATIVE_ASCII_RE = re.compile(rb"[\x20-\x7e]{%d,}" % _MIN_NATIVE_RUN)

# 常见文件扩展名集合：用于把 "config.json" 这类文件名误判为域名时排除。
_FILE_EXT_TLDS: frozenset[str] = frozenset(
    {
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "bmp",
        "svg",
        "ico",
        "json",
        "xml",
        "html",
        "htm",
        "css",
        "js",
        "ts",
        "java",
        "kt",
        "so",
        "dex",
        "class",
        "jar",
        "aar",
        "txt",
        "md",
        "properties",
        "cfg",
        "conf",
        "ini",
        "yml",
        "yaml",
        "ttf",
        "otf",
        "woff",
        "woff2",
        "mp3",
        "mp4",
        "wav",
        "ogg",
        "webm",
        "pdf",
        "zip",
        "gz",
        "apk",
        "db",
        "dat",
        "bin",
        "plist",
        "pem",
        "key",
        "crt",
        "smali",
    }
)

# 常见 TLD：末段命中即认可为域名（不再走类名/包名启发式）。
# 单一真源在 core.tld_policy（URL_HOST_TLDS，顶部 import 别名）；宽窄双轨的完整
# 设计理由（为什么不与 _SAFE_BARE_TLDS 统一）见该模块 docstring。

# 裸域名提取的"安全 TLD 白名单"：仅当末段属此集合才认裸域名。
# 刻意剔除与压缩 JS / 代码标识符高频撞车的短 TLD（id/top/to/me/cc/in/so/ai/im/
# info/store/online/work/link/live/win/name/...）——这些真域名仍可经 URL 的 host 抽到，
# 但作为"裸点分串"出现时几乎全是 a.id / rect.top / f32.store / console.info 之类的代码。
# 这是 JS 混合应用（uni-app/H5+）里把域名误报压到可用水平的关键。
# 单一真源在 core.tld_policy（BARE_STRICT_TLDS，顶部 import 别名）。

# 作为"注册主体段"(SLD，TLD 前一段)出现时几乎一定是代码而非域名的常见词。
_CODE_WORDS: frozenset[str] = frozenset(
    {
        "this", "self", "window", "document", "arguments", "console",
        "builder", "component", "child", "container", "clazz", "class",
        "ro", "build", "data", "config", "prototype", "exports", "target",
        "context", "position", "rect", "props", "state", "util", "index",
        "style", "node", "parent", "event", "model", "scope", "options",
        "params", "result", "status", "value", "length", "name", "type",
        "item", "list", "view", "scroll", "offset", "client", "current",
    }
)

# 二进制类扩展：位于 assets/res/raw 等目录但属图片/字体/媒体/压缩等，跳过文本扫描。
_BINARY_EXTS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".mp3",
        ".mp4",
        ".wav",
        ".ogg",
        ".webm",
        ".m4a",
        ".aac",
        ".flac",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".apk",
        ".jar",
        ".aar",
        ".dex",
        ".bin",
        ".dat",
        ".db",
        ".keystore",
        ".jks",
    }
)

# 反向域名包名常见根段：用于识别 Java/Kotlin 全限定标识符（非域名）。
_PACKAGE_ROOTS: frozenset[str] = frozenset(
    {
        "com",
        "cn",
        "org",
        "net",
        "io",
        "android",
        "androidx",
        "java",
        "javax",
        "kotlin",
        "kotlinx",
        "dalvik",
        "okhttp3",
        "okio",
        "retrofit2",
    }
)


@dataclass
class _Rules:
    """端点提取规则（从 YAML 规整，缺失用兜底）。"""

    noise_hosts: frozenset[str] = field(default_factory=frozenset)
    noise_substrings: tuple[str, ...] = ()
    resource_exts: tuple[str, ...] = ()
    resource_dirs: tuple[str, ...] = ()
    snippet_max: int = _DEFAULT_SNIPPET_MAX
    noise_ips: frozenset[str] = field(default_factory=frozenset)


def _pos_in_consumed(consumed: list[tuple[int, int]], pos: int) -> bool:
    """pos 是否落在某个已被 URL 覆盖的区间内（半开 [start, end)）。

    ``consumed`` 由 ``_scan_text`` 按 ``_URL_RE.finditer`` 顺序追加，故区间按 start
    严格升序且互不重叠（每段是对应 URL 匹配的子区间）。据此用 bisect 定位候选区间：
    找到 start <= pos 的最右一个区间，只需检查该区间的 end 即可，无需线性扫全部区间
    （旧实现对每个 IP/域名候选 O(URL) 全扫，密集样本上 O(URL×候选)）。

    判定结果与旧 ``any(start <= pos < end for start, end in consumed)`` 逐点一致。
    """
    if not consumed:
        return False
    # bisect_right 按 (start,) 找插入点：所有 start <= pos 的区间都在其左侧，取最右一个。
    idx = bisect.bisect_right(consumed, (pos, float("inf"))) - 1
    if idx < 0:
        return False
    start, end = consumed[idx]
    return pos < end


class EndpointsAnalyzer(BaseAnalyzer):
    """从 dex/resource/native/manifest 提取 URL/域名/IP 端点；另产一条回环占位启发式 Finding
    （硬编码非标准回环 IP + native 库 → 疑似 native 运行时取址占位架构，见 _native_runtime_addressing_finding）。"""

    name: str = "endpoints"
    meta_key_categories = {
        'algo_domain_candidate_count': 'record',
        'cleartext_count': 'record',
        'dex_scanned': 'coverage',
        'dex_strings_truncated': 'coverage',
        'domain_count': 'record',
        'endpoint_total': 'record',
        'ip_count': 'record',
        'native_files_scanned': 'coverage',
        'private_count': 'record',
        'resource_files_read_failed': 'coverage',
        'resource_files_scanned': 'coverage',
        'resource_listing_failed': 'coverage',
        'url_count': 'record',
    }
    meta_keys = frozenset(meta_key_categories)
    requires: list[str] = []  # 纯静态，永远可用
    #: 来源档判据语境（analyze 按 ctx.platform 覆写；类级默认兜底直调扫描函数的路径）。
    _tier_context: str = "apk"

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        rules = self._load_rules()
        collector = EndpointCollector()
        # 来源档判据的语境：web 证据不适用 APK 的 glob 先验（站点自有代码必然压缩过，
        # `*.min.js`/`*/dist/*` 在 web 上不是 vendor 信号）。判据分歧见 infra.domain_source_tier。
        self._tier_context = "web" if getattr(ctx, "platform", "android") == "web" else "apk"

        # 四路数据源各自 try/except，单源失败不影响其余。
        retained_url_shortcuts: dict[str, str] = {}
        dex_ok, dex_truncated = self._scan_dex(ctx, collector, rules, retained_url_shortcuts=retained_url_shortcuts)
        self._scan_manifest(ctx, collector, rules)
        res_count, res_failed, res_list_failed = self._scan_resources(
            ctx, collector, rules, retained_url_shortcuts=retained_url_shortcuts,
        )
        native_count = self._scan_native(ctx, collector, rules)

        # 稳定排序：kind(url<domain<ip) → value，便于报告/测试确定。
        endpoints = collector.endpoints({"url": 0, "domain": 1, "ip": 2})
        algo_candidate_count = self._annotate_algo_domain_morphology(endpoints)
        result.endpoints = endpoints

        kinds = {"url": 0, "domain": 0, "ip": 0}
        for ep in endpoints:
            kinds[ep.kind] = kinds.get(ep.kind, 0) + 1
        result.meta.update(
            {
                "algo_domain_candidate_count": algo_candidate_count,
                "dex_scanned": dex_ok,
                "dex_strings_truncated": dex_truncated,
                "resource_files_scanned": res_count,
                # ★读失败与列举失败单独记：只有成功数时，「扫了 1 个漏了 99 个」与「扫全了」
                #   在数据上不可分，可见性求值会据此签发「静态端点已穷尽」。
                "resource_files_read_failed": res_failed,
                "resource_listing_failed": res_list_failed,
                "native_files_scanned": native_count,
                "endpoint_total": len(endpoints),
                "url_count": kinds.get("url", 0),
                "domain_count": kinds.get("domain", 0),
                "ip_count": kinds.get("ip", 0),
                "cleartext_count": sum(1 for e in endpoints if e.is_cleartext),
                "private_count": sum(1 for e in endpoints if e.is_private),
            }
        )
        logger.info(
            "[%s] 提取端点 %d 个（url=%d domain=%d ip=%d）",
            self.name,
            len(endpoints),
            kinds.get("url", 0),
            kinds.get("domain", 0),
            kinds.get("ip", 0),
        )
        finding = self._native_runtime_addressing_finding(ctx)
        if finding is not None:
            result.findings.append(finding)
        return result

    def _annotate_algo_domain_morphology(self, endpoints: list[Endpoint]) -> int:
        """对已提取的公网域名端点做离线 RD9 形态弱分类（仅附复核元数据，不产 Lead/Finding）。"""
        scorer = _load_rd9_model()
        if scorer is None:
            return 0
        candidate_count = 0
        screened = 0
        for ep in endpoints:
            if ep.kind != "domain" or ep.is_private:
                continue
            if screened >= _MAX_ALGO_DOMAIN_SCREEN:
                break
            screened += 1
            try:
                verdict = scorer.score_domain(ep.value)
            except Exception as exc:
                logger.warning(
                    "[%s] RD9 域名形态分类异常，已跳过该端点（%s）",
                    self.name,
                    type(exc).__name__,
                )
                continue
            if verdict["is_algo_subdomain"] or verdict["cloud_or_dynamic_exempt"]:
                ep.enrichment["algo_domain_morphology"] = verdict
            if verdict["is_algo_subdomain"]:
                candidate_count += 1
        return candidate_count

    # ------------------------------------------------------------------
    # 回环占位启发式：native 运行时取址架构识别
    # ------------------------------------------------------------------

    def _nonstandard_loopback_ips(self, ctx: "AnalysisContext") -> list[tuple[str, str]]:
        """扫 dex 字符串 + manifest **原文**，找"非 127.0.0.1 的回环 IP"字面（127.0.0.0/8、排除 localhost）。

        返回 ``[(ip, source)]``，``source ∈ {"dex", "manifest"}`` 为该字面**首见来源**——供 Finding 证据
        如实溯源（manifest-only 命中不再被误记为 dex）。

        ★不走已抽取的 endpoints：回环/保留段 IP 在端点抽取时被"裸 IP 去噪"当噪音丢了（正是要识破的
        「静默丢」）。标准 127.0.0.1 是常见 localhost 引用（开发/代理），噪声大不采；把**具体的**非标准回环
        地址（如 127.0.209.162）硬编码成后端连接地址才是反常信号——多见于 native 运行时取址占位架构。
        扫描按 _MAX_DEX_STRINGS 封顶、结果去重限量，绝不抛。
        """
        import ipaddress
        out: list[tuple[str, str]] = []
        seen: set[str] = set()

        def _harvest(text: str, source: str) -> None:
            for m in _LOOPBACK_IPV4_RE.findall(text or ""):
                if m in seen:
                    continue
                try:
                    ip = ipaddress.ip_address(m)
                except ValueError:
                    continue
                if ip.version == 4 and ip.is_loopback and m != "127.0.0.1":
                    seen.add(m)
                    out.append((m, source))
                    if len(out) >= 20:  # 限量：够作证据即止
                        return

        try:
            for idx, record in enumerate(iter_dex_records(ctx)):
                if idx >= _MAX_DEX_STRINGS or len(out) >= 20:
                    break
                s = record.value
                if "127." in s:
                    _harvest(s, "dex")
        except Exception:  # noqa: BLE001 — 单源扫描失败不影响启发式整体
            logger.debug("[%s] 扫 dex 找回环 IP 失败", self.name, exc_info=True)
        try:
            mx = getattr(ctx, "manifest_xml", "") or ""
            if "127." in mx:
                _harvest(mx, "manifest")
        except Exception:  # noqa: BLE001
            logger.debug("[%s] 扫 manifest 找回环 IP 失败", self.name, exc_info=True)
        return out

    def _native_runtime_addressing_finding(self, ctx: "AnalysisContext") -> "Finding | None":
        """★回环占位启发式（A3，识破诱饵地址）：硬编码的非标准回环 IP + 存在 native 库 →
        疑似"native 运行时取址占位"架构——127.x 是本地代理占位、真后端由 .so 解密下发通道后运行时决定。

        此前这类 127.x 端点被一律当私网静默丢，丢掉了这个家族级架构信号。产 Finding 而非丢：明确
        提示"别对该回环地址空调证，真后端在 native / DNS TXT 等下发通道，须动态抓包或逆向 .so 取"。
        无非标准回环 IP 或无 native 库 → None（不误报）。
        """
        loopbacks = self._nonstandard_loopback_ips(ctx)
        if not loopbacks:
            return None
        try:
            native_paths, _ = self._collect_so_paths(ctx)
            has_native = bool(native_paths)
        except Exception:  # noqa: BLE001 — 启发式旁路，采集失败即保守不产 Finding
            logger.debug("[%s] 采集 .so 判定 native 存在性失败", self.name, exc_info=True)
            return None
        if not has_native:
            return None
        shown = "、".join(ip for ip, _ in loopbacks[:5])
        return Finding(
            id="NATIVE-RUNTIME-ADDRESSING-PLACEHOLDER",
            title="疑似 native 运行时取址占位架构（硬编码回环地址 + native 库）",
            severity=Severity.MEDIUM,
            confidence=Confidence.LOW,  # 启发式：合法本地代理/调试亦可能用非标准回环
            category="anti_analysis",
            description=(
                f"App 把非标准回环地址硬编码成后端连接地址（{shown}），且存在 native 库。这常见于"
                "「native 起本地监听、App 连本地端口、真实后端由 .so 运行时（解密下发通道 / DNS TXT / "
                "远程配置）决定」的取址占位架构——该 127.x 是**本地代理占位、非真实服务器**。"
                "★ 启发式信号：合法本地代理 / 调试转发亦可能用非标准回环，须结合 native 混淆 / 下发通道研判。"
            ),
            recommendation=(
                "别把该回环地址当调证目标（对内网空调证）。真实后端由 native 运行时决定：宜动态抓包"
                "（floor PCAP / socket 归因拿实际连接的公网 IP:端口），或逆向 .so 的下发通道（DNS TXT / "
                "远程配置解密）取真实后端；把该占位架构作为技术画像用于跨样本家族关联。"
            ),
            evidences=[
                Evidence(source=source, location="hardcoded-endpoint", snippet=ip)
                for ip, source in loopbacks[:5]
            ],
        )

    # ------------------------------------------------------------------
    # 数据源扫描
    # ------------------------------------------------------------------

    def _scan_dex(
        self,
        ctx: "AnalysisContext",
        collector: EndpointCollector,
        rules: _Rules,
        *,
        retained_url_shortcuts: dict[str, str] | None = None,
    ) -> tuple[bool, bool]:
        """扫 DEX 字符串池。返回 (是否成功遍历, 是否因超上限被截断)。

        截断标记暴露给 meta（dex_strings_truncated），使"字符串池超 _MAX_DEX_STRINGS
        被截断、后段字符串未扫"这一降级在报告里可见，而非静默丢失端点。
        """
        if getattr(ctx, "dex_available", True) is False:
            return False, False
        truncated = False
        from fxapk.analyzers._common import (
            ios_known_bundle_identifiers,
            is_ios_profile_non_url_record,
            is_single_structured_url_candidate,
            is_valid_network_url,
            parse_ip_any,
            record_evidence_source,
            windows_known_binary_identifiers,
        )

        excluded_bare_domains = ios_known_bundle_identifiers(ctx) | windows_known_binary_identifiers(ctx)
        try:
            for idx, record in enumerate(iter_dex_records(ctx)):
                if idx >= _MAX_DEX_STRINGS:
                    logger.warning(
                        "[%s] DEX 字符串超过上限 %d，截断扫描", self.name, _MAX_DEX_STRINGS
                    )
                    truncated = True
                    break
                s = record.value
                if not s:
                    continue
                try:
                    from urllib.parse import urlsplit

                    if is_ios_profile_non_url_record(record):
                        continue
                    prov = record.provenance if isinstance(record.provenance, dict) else None
                    loc = record.locator if isinstance(record.locator, dict) else None
                    allow_bare_ip = True
                    allow_bare_domain = True
                    leaf_key = ""
                    is_plist = isinstance(prov, dict) and prov.get("source") == "plist"
                    is_binary_literal = isinstance(prov, dict) and prov.get("source") in {
                        "macho", "pe", "dotnet", "pyinstaller",
                    }
                    if is_plist and isinstance(prov, dict):
                        allow_bare_ip, allow_bare_domain, leaf_key = _plist_bare_host_flags(prov, loc)
                    elif isinstance(prov, dict) and prov.get("source") == "pe" and prov.get("kind") == "pe_version":
                        vkey = str(prov.get("version_key") or "").strip().replace(" ", "").replace("_", "").replace("-", "").lower()
                        if vkey in {
                            "fileversion", "productversion", "assemblyversion",
                            "assemblyfileversion", "assemblyinformationalversion",
                            "specialbuild", "privatebuild",
                        } or vkey.endswith("version"):
                            allow_bare_ip = False
                        elif vkey in {"originalfilename", "internalname"}:
                            allow_bare_domain = False
                    elif isinstance(prov, dict) and prov.get("source") == "msi" and prov.get("kind") == "msi_property":
                        pkey = str(prov.get("property_key") or "").strip().replace(" ", "").replace("_", "").replace("-", "").lower()
                        if pkey.endswith("version") or pkey in {
                            "productversion", "fileversion", "installerversion", "versionnt", "versionnt64",
                        }:
                            allow_bare_ip = False
                    elif isinstance(prov, dict) and prov.get("source") in {"pe", "dotnet", "pyinstaller"}:
                        oid_m = re.match(r"^(\s*)(\d+(?:\.\d+){3})(?=\s*=|\s*$)", s)
                        if oid_m and oid_m.group(2).startswith(infra._OID_ARC_PREFIXES):
                            s = oid_m.group(1) + (" " * len(oid_m.group(2))) + s[oid_m.end(2):]
                    ev_source, ev_location = record_evidence_source(
                        record,
                        fallback_platform=str(getattr(ctx, "platform", "android") or "android").strip().lower(),
                    )
                    is_url_shortcut = (
                        isinstance(prov, dict)
                        and prov.get("source") == "url"
                        and prov.get("field") == "URL"
                    )
                    is_msi_prop = (
                        isinstance(prov, dict)
                        and prov.get("source") == "msi"
                        and prov.get("kind") == "msi_property"
                    )
                    if (is_plist or is_binary_literal or is_url_shortcut or is_msi_prop) and isinstance(prov, dict):
                        s_strip = s.strip()
                        s_low = s_strip.lower()
                        is_profile_url_leaf = (
                            prov.get("is_profile_payload") is True
                            and leaf_key in {"url", "serverurl", "checkinurl"}
                        )
                        looks_like_single_url = is_single_structured_url_candidate(s_strip)
                        if is_profile_url_leaf or looks_like_single_url:
                            if is_valid_network_url(s_strip):
                                if is_url_shortcut and retained_url_shortcuts is not None:
                                    u_member = prov.get("member")
                                    if isinstance(u_member, str) and u_member:
                                        retained_url_shortcuts.setdefault(u_member, s_strip)
                                raw_host = (urlsplit(s_strip).hostname or "").strip().lower().rstrip(".")
                                ip_res = parse_ip_any(raw_host)
                                if raw_host and not self._is_noise(s_strip, raw_host, rules):
                                    is_cleartext = s_low.startswith(("http://", "ws://"))
                                    is_private = ip_res[1] if ip_res is not None else _host_is_private(raw_host)
                                    ev_obj = Evidence(
                                        source=ev_source,
                                        location=ev_location,
                                        snippet=_truncate(s_strip, rules.snippet_max),
                                        provenance=dict(prov),
                                        locator=dict(loc or {}),
                                    )
                                    collector.add(
                                        s_strip, "url", ev_obj, is_cleartext=is_cleartext, is_private=is_private,
                                    )
                                    if ip_res is not None:
                                        ip_str = str(ip_res[0])
                                        if ip_str not in rules.noise_ips:
                                            collector.add(ip_str, "ip", ev_obj, is_private=ip_res[1])
                                            collector.mark_tier(
                                                ip_str,
                                                infra.domain_source_tier(ev_location, len(s), context=self._tier_context),
                                            )
                                    elif _url_host_tld_ok(raw_host) or raw_host.rsplit(".", 1)[-1].startswith("xn--"):
                                        collector.add(raw_host, "domain", ev_obj, is_private=is_private)
                                        collector.mark_tier(
                                            raw_host,
                                            infra.domain_source_tier(ev_location, len(s), context=self._tier_context),
                                        )
                            continue
                    self._scan_text(
                        s, ev_source, ev_location, collector, rules, bulk_len=len(s),
                        provenance=prov or None,
                        locator=loc or None,
                        offset_unit="decoded-text-codepoint",
                        allow_bare_ip=allow_bare_ip,
                        allow_bare_domain=allow_bare_domain,
                        excluded_bare_domains=excluded_bare_domains,
                    )
                except Exception:
                    logger.exception("[%s] 解析 DEX 字符串失败，跳过该条", self.name)
        except Exception:
            logger.exception("[%s] 遍历 dex_strings 失败", self.name)
            return False, truncated
        return True, truncated

    def _scan_manifest(
        self, ctx: "AnalysisContext", collector: EndpointCollector, rules: _Rules
    ) -> None:
        try:
            manifest = ctx.manifest_xml
        except Exception:
            logger.exception("[%s] 读取 manifest_xml 失败", self.name)
            return
        if not isinstance(manifest, str) or not manifest:
            return
        try:
            self._scan_text(
                manifest, "manifest", "AndroidManifest.xml", collector, rules, bulk_len=0,
                provenance={"extractor": "endpoints-v1", "member_path": "AndroidManifest.xml"},
                offset_unit="decoded-text-codepoint",
            )
        except Exception:
            logger.exception("[%s] 解析 manifest 文本失败", self.name)

    def _scan_resources(
        self,
        ctx: "AnalysisContext",
        collector: EndpointCollector,
        rules: _Rules,
        *,
        retained_url_shortcuts: dict[str, str] | None = None,
    ) -> tuple[int, int, bool]:
        """扫资源文本文件（.xml/.json/assets/res/raw 等）。

        Returns:
            ``(成功扫描数, 读取失败数, 列举是否整体失败)``。

        ★三者必须分开报，不能只报一个成功数：下游 :mod:`fxapk.core.visibility` 要据此判断
        「资源这一层到底看没看全」。读失败被静默跳过时，"扫了 1 个"与"扫全了"在数据上完全
        一样，报告就会以「静态端点已穷尽」签发一份漏读了藏配置的 assets 的分析——而畸形
        zip 条目正是本域对手盘在用的手法，跳读不是偶发噪声。
        """
        try:
            files = [p for p in ctx.list_files() if isinstance(p, str)]
        except Exception:
            logger.exception("[%s] 读取 list_files 失败（资源扫描）", self.name)
            # ★区别于「一个资源目标都没有」：那是 (0, 0, False)，这是"压根没能列举"。
            return 0, 0, True

        from fxapk.analyzers._common import (
            HBC_MAGICS,
            ios_bundle_member_sets,
            ios_directory_resource_gap_count,
            ios_incomplete_plist_members,
            windows_resource_gap_count,
            windows_zip_budget_excluded_index,
            windows_zip_excluded_members,
            windows_zip_member_token,
            windows_zip_other_excluded_tokens,
        )

        ios_hermes, ios_parsed_plists = ios_bundle_member_sets(ctx)
        ios_incomplete_plists = ios_incomplete_plist_members(ctx)
        scanned = 0
        duplicate_paths = {path for path, count in Counter(files).items() if count > 1}
        failed = ios_directory_resource_gap_count(ctx) + windows_resource_gap_count(ctx)
        is_windows_ctx = str(getattr(ctx, "platform", "") or "").strip().lower() == "windows"
        win_zip_excluded = windows_zip_excluded_members(ctx) if is_windows_ctx else frozenset()
        budget_tokens, budget_count = (
            windows_zip_budget_excluded_index(ctx) if is_windows_ctx else (frozenset(), 0)
        )
        other_tokens = windows_zip_other_excluded_tokens(ctx) if is_windows_ctx else frozenset()
        deduped_zip_excluded: set[str] = set()
        zip_excluded_read_ok: set[str] = set()
        for path in files:
            if not ios_extensionless_text(ctx, path) and not self._is_resource_target(path, rules, is_windows=is_windows_ctx):
                continue
            if path in ios_hermes:
                continue
            token = windows_zip_member_token(path) if (budget_tokens or other_tokens) else ""
            in_budget_index = token in budget_tokens
            data = self._safe_read(ctx, path)
            if data is None:
                # 命中了资源目标却读不出来（坏 CRC / 畸形局部头 / 超尺寸闸）——这是本次分析的
                # 实测缺口，必须计数，不能无痕 continue；已在 Windows ZIP 排除计数内的条目仅去重一次。
                if (path in win_zip_excluded or in_budget_index or token in other_tokens) and path not in deduped_zip_excluded:
                    deduped_zip_excluded.add(path)
                else:
                    failed += 1
                continue
            if in_budget_index:
                # A42：仅对加载阶段记入预算排除索引、且本次完整回读（长度与声明一致）的成员冲销缺口；
                # CRC/读取失败等完整性异常成员不在索引内，不会借"返回了字节"被抹掉。
                try:
                    declared_len = ctx.declared_size(path)
                except Exception:
                    declared_len = None
                if type(declared_len) is int and declared_len == len(data):
                    zip_excluded_read_ok.add(path)
            if bytes(data[:8]) in HBC_MAGICS:
                continue
            if path in ios_parsed_plists:
                if path in ios_incomplete_plists:
                    failed += 1
                else:
                    scanned += 1
                continue
            if path in ios_incomplete_plists:
                failed += 1
                continue
            member_sha256 = hashlib.sha256(data).hexdigest()
            low_path = path.lower()
            is_windows_js = is_windows_ctx and low_path.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"))
            is_windows_html = is_windows_ctx and low_path.endswith((".html", ".htm"))
            blank_shortcut_url = (
                retained_url_shortcuts.get(path)
                if (is_windows_ctx and retained_url_shortcuts and low_path.endswith(".url"))
                else None
            )
            win_mask_kind = ""
            if low_path.endswith(".manifest") or (is_windows_ctx and low_path.endswith((".config", ".xml"))):
                win_mask_kind = "xml"
            elif is_windows_ctx and (
                low_path.endswith((".inf", ".ini", ".cfg", ".conf", ".env", ".properties", ".toml"))
                or posixpath.basename(low_path) == ".env"
                or posixpath.basename(low_path).startswith(".env.")
            ):
                win_mask_kind = "inf"
            elif is_windows_ctx and low_path.endswith(".json"):
                win_mask_kind = "json"
            bom_spec = self._detect_utf_bom(data)
            if bom_spec is not None:
                if not self._scan_utf_bom_resource(
                    data, bom_spec, path, collector, rules,
                    provenance={"extractor": "endpoints-v1", "member_path": path,
                                "member_sha256": member_sha256},
                    locator_enabled=path not in duplicate_paths,
                    mask_version_kind=win_mask_kind,
                    allow_bare_ip=(not is_windows_js),
                    allow_bare_domain=(not is_windows_js),
                    blank_shortcut_url=blank_shortcut_url,
                ):
                    failed += 1
                    continue
                scanned += 1
                continue
            if is_windows_ctx:
                win_enc = "utf-8"
                win_text: str | None = None
                try:
                    win_text = data.decode("utf-8-sig", errors="strict")
                except UnicodeDecodeError as exc:
                    logger.debug("[%s] Windows 资源非 UTF-8，尝试 GB18030：%s (%s)", self.name, path, type(exc).__name__)
                    if b"\x00" not in data:
                        try:
                            win_text = data.decode("gb18030", errors="strict")
                            win_enc = "gb18030"
                        except UnicodeDecodeError as gbk_exc:
                            logger.debug("[%s] Windows 资源非 GB18030，保留 ASCII 片段并计缺口：%s (%s)", self.name, path, type(gbk_exc).__name__)
                if win_text is None:
                    failed += 1
                    win_enc = "ascii-fallback"
                    win_text = re.sub(
                        rb"""[^\x00-\x20"'<>()\[\]{}\x7f]+""",
                        lambda m: m.group(0) if m.group(0).isascii() else (b" " * len(m.group(0))),
                        data,
                    ).decode("ascii")
                else:
                    scanned += 1
                if blank_shortcut_url:
                    win_text = _blank_internet_shortcut_url(win_text, blank_shortcut_url)
                if win_mask_kind:
                    from fxapk.analyzers._common import mask_windows_version_text

                    win_text = mask_windows_version_text(win_text, kind=win_mask_kind)
                win_prov = {"extractor": "endpoints-v1", "member_path": path,
                            "member_sha256": member_sha256, "encoding": win_enc}
                win_unit = "decoded-text-codepoint" if path not in duplicate_paths else None
                if is_windows_html:
                    self._scan_text(
                        win_text, "resource", path, collector, rules, bulk_len=0,
                        provenance=win_prov, offset_unit=win_unit, base_offset=0,
                        allow_bare_ip=False, allow_bare_domain=False,
                    )
                    html_no_script = _blank_html_scripts(win_text)
                    self._scan_text(
                        html_no_script, "resource", path, collector, rules, bulk_len=0,
                        provenance=win_prov, offset_unit=win_unit, base_offset=0,
                        allow_bare_ip=True, allow_bare_domain=True,
                    )
                else:
                    self._scan_text(
                        win_text, "resource", path, collector, rules, bulk_len=0,
                        provenance=win_prov, offset_unit=win_unit, base_offset=0,
                        allow_bare_ip=(not is_windows_js),
                        allow_bare_domain=(not is_windows_js),
                    )
                continue
            scanned += 1
            scan_data = data
            if win_mask_kind:
                from fxapk.analyzers._common import mask_windows_version_bytes

                scan_data = mask_windows_version_bytes(data, kind=win_mask_kind)
            # 分块扫描：大文件按块解码 + 扫，块间重叠避免跨界漏匹配；小文件整体扫（行为不变）。
            self._scan_bytes_chunked(
                scan_data, "resource", path, collector, rules, self._decode_latin1,
                provenance={"extractor": "endpoints-v1", "member_path": path,
                            "member_sha256": member_sha256},
                locator_enabled=path not in duplicate_paths,
                allow_bare_ip=(not is_windows_js),
                allow_bare_domain=(not is_windows_js),
            )
        if zip_excluded_read_ok:
            failed = max(0, failed - min(len(zip_excluded_read_ok), budget_count))
        return scanned, failed, False

    def _scan_native(
        self, ctx: "AnalysisContext", collector: EndpointCollector, rules: _Rules
    ) -> int:
        """扫 native .so：read_file 后正则抽可见 ASCII 串再匹配。返回扫描文件数。"""
        paths, duplicate_paths = self._collect_so_paths(ctx)
        scanned = 0
        for path in paths:
            data = self._safe_read(ctx, path)
            if data is None:
                continue
            scanned += 1
            # 分块抽 ASCII 串：大 .so（如 12MB+ libweexjss.so）按块跑，块间重叠避免跨界
            # 的端点 ASCII run 被切断；小文件整体扫（行为不变）。
            self._scan_native_bytes_chunked(
                data, path, collector, rules,
                provenance={"extractor": "endpoints-v1", "member_path": path,
                            "member_sha256": hashlib.sha256(data).hexdigest()},
                locator_enabled=path not in duplicate_paths,
            )
        return scanned

    # ------------------------------------------------------------------
    # 大文件分块扫描（不漏端点：扫完整个文件而非截断到前 8MB）
    # ------------------------------------------------------------------

    def _scan_bytes_chunked(
        self,
        data: bytes,
        source: str,
        location: str,
        collector: EndpointCollector,
        rules: _Rules,
        decode: Callable[[bytes], str],
        *,
        provenance: dict[str, str] | None = None,
        locator_enabled: bool = True,
        allow_bare_ip: bool = True,
        allow_bare_domain: bool = True,
    ) -> None:
        """对完整 bytes 分块解码 + 扫描（resource 通道），块间重叠避免跨界漏匹配。

        ``<= _CHUNK_THRESHOLD_BYTES`` 直接整体扫（行为/性能与改前一致）；超阈值按
        ``(_SCAN_CHUNK_BYTES - _SCAN_OVERLAP_BYTES)`` 步进、每块取
        ``[start, start+_SCAN_CHUNK_BYTES]`` 字节，decode 后 :meth:`_scan_text`。
        去重由 ``collector.add`` 兜底（同 value 跨块只合并 evidence，不重复产端点；同
        location+snippet 的 evidence 也去重 → 重叠不致端点/证据虚增）。
        """
        n = len(data)
        if n <= _CHUNK_THRESHOLD_BYTES:
            text = decode(data)
            if text:
                try:
                    self._scan_text(text, source, location, collector, rules, bulk_len=0,
                                    provenance=provenance,
                                    offset_unit="byte" if locator_enabled else None, base_offset=0,
                                    allow_bare_ip=allow_bare_ip, allow_bare_domain=allow_bare_domain)
                except Exception:
                    logger.exception("[%s] 解析文件失败，跳过：%s", self.name, location)
            return

        logger.debug(
            "[%s] 大文件分块扫描（%d 字节，块大小 %d，重叠 %d）：%s",
            self.name,
            n,
            _SCAN_CHUNK_BYTES,
            _SCAN_OVERLAP_BYTES,
            location,
        )
        view = memoryview(data)
        try:
            step = _SCAN_CHUNK_BYTES - _SCAN_OVERLAP_BYTES
            start = 0
            prev_overlap_chars = 0
            while start < n:
                raw_end = min(n, start + _SCAN_CHUNK_BYTES)
                end, hit_delim = self._extend_to_delim_byte(view, raw_end)
                is_final = end >= n
                text = decode(bytes(view[start:end]))
                if is_final:
                    next_start = n
                elif hit_delim:
                    next_start = end
                else:
                    next_start = min(end, start + step)
                    if next_start <= start:
                        next_start = end
                exact_chars = len(text) == end - start
                if text:
                    try:
                        self._scan_text(
                            text, source, location, collector, rules, bulk_len=0,
                            provenance=provenance,
                            offset_unit="byte" if locator_enabled else None, base_offset=start,
                            min_match_end=prev_overlap_chars if exact_chars else 0,
                            has_more_chunks=not is_final,
                            allow_bare_ip=allow_bare_ip,
                            allow_bare_domain=allow_bare_domain,
                        )
                    except Exception:
                        logger.exception("[%s] 分块扫描失败，跳过该块：%s", self.name, location)
                prev_overlap_chars = (
                    (end - next_start)
                    if (not is_final and not hit_delim and exact_chars and next_start < end)
                    else 0
                )
                start = next_start
        finally:
            view.release()

    def _scan_native_bytes_chunked(
        self,
        data: bytes,
        location: str,
        collector: EndpointCollector,
        rules: _Rules,
        *,
        provenance: dict[str, str] | None = None,
        locator_enabled: bool = True,
    ) -> None:
        """对完整 native bytes 分块抽 ASCII 串再扫，块间重叠避免跨界 ASCII run 被切断。

        ``<= _CHUNK_THRESHOLD_BYTES`` 整体扫；超阈值按字节分块（重叠 8KB > 任何真实端点串
        且 > ``_MIN_NATIVE_RUN``，跨块 ASCII run 在某块内完整出现）。去重同 collector 兜底。
        """
        n = len(data)
        if n <= _CHUNK_THRESHOLD_BYTES:
            self._scan_native_chunk(data, location, collector, rules,
                                    provenance=provenance, base_offset=0,
                                    locator_enabled=locator_enabled)
            return

        logger.debug(
            "[%s] 大 native 分块扫描（%d 字节，块大小 %d，重叠 %d）：%s",
            self.name,
            n,
            _SCAN_CHUNK_BYTES,
            _SCAN_OVERLAP_BYTES,
            location,
        )
        step = _SCAN_CHUNK_BYTES - _SCAN_OVERLAP_BYTES
        start = 0
        while start < n:
            self._scan_native_chunk(
                data[start : start + _SCAN_CHUNK_BYTES], location, collector, rules,
                provenance=provenance, base_offset=start,
                locator_enabled=locator_enabled,
            )
            start += step

    def _scan_native_chunk(
        self,
        chunk: bytes,
        location: str,
        collector: EndpointCollector,
        rules: _Rules,
        *,
        provenance: dict[str, str] | None = None,
        base_offset: int = 0,
        locator_enabled: bool = True,
    ) -> None:
        """对一段 native bytes 抽可见 ASCII 串并逐串扫端点。单块异常吞 + logging，不炸整体。"""
        try:
            for m in _NATIVE_ASCII_RE.finditer(chunk):
                raw_run = m.group()
                if b"." not in raw_run and b"://" not in raw_run:
                    continue
                ascii_run = raw_run.decode("ascii", errors="ignore")
                if not ascii_run:
                    continue
                self._scan_text(
                    ascii_run, "native", location, collector, rules, bulk_len=len(ascii_run),
                    provenance=provenance, offset_unit="byte" if locator_enabled else None,
                    base_offset=base_offset + m.start(),
                )
        except Exception:
            logger.exception("[%s] 解析 native 文件失败，跳过：%s", self.name, location)

    # ------------------------------------------------------------------
    # 文本 → 端点
    # ------------------------------------------------------------------

    def _scan_text(
        self,
        text: str,
        source: str,
        location: str,
        collector: EndpointCollector,
        rules: _Rules,
        *,
        bulk_len: int,
        provenance: dict[str, str] | None = None,
        locator: dict[str, object] | None = None,
        offset_unit: str | None = None,
        base_offset: int = 0,
        min_match_end: int = 0,
        has_more_chunks: bool = False,
        allow_bare_ip: bool = True,
        allow_bare_domain: bool = True,
        excluded_bare_domains: frozenset[str] = frozenset(),
    ) -> None:
        """在一段文本里抽 URL / 域名 / IP，命中加入 collector。

        ``bulk_len``：供 bulk-string 档判据用的「单条字面量长度」。★必传、不许拿
        ``len(text)`` 兜底——yaml 语义是「**单条** dex 字符串/字面量超阈值（2000）」，
        而本函数的 ``text`` 在 manifest/resource 通道是整份 XML / 整文件 / 4MB 分块，
        长度必超阈值，等于把这些来源里的端点**整批**误判 bulk-string 降档（实测
        3.8KB 的 assets 配置里的真后端就中招，且域名侧连富化都不发起）。约定：
        dex / native 逐条通道传 ``len(text)``（此时 text 就是单条），manifest /
        resource 整块通道传 0（只让路径 glob 判据生效，与 web_evidence 同取舍）。
        """
        has_scheme = "://" in text
        has_dot = "." in text
        if not has_dot and not has_scheme:
            return

        def make_evidence(snippet: str, match_start: int) -> Evidence:
            loc = dict(locator or {})
            if provenance and (locator is not None or offset_unit is not None):
                if "byte_offset" in loc and isinstance(loc.get("offset_unit"), str):
                    loc["char_offset"] = base_offset + match_start
                    loc["char_offset_unit"] = "decoded-text-codepoint"
                elif offset_unit == "byte":
                    loc["byte_offset"] = base_offset + match_start
                    loc["offset_unit"] = offset_unit
                elif offset_unit:
                    loc["char_offset"] = base_offset + match_start
                    loc["offset_unit"] = offset_unit
                elif not loc.get("offset_unit"):
                    loc["offset_unit"] = "unknown"
            return Evidence(source=source, location=location, snippet=snippet,
                            provenance=dict(provenance or {}), locator=loc)

        # 1) URL（最具体，先抽）。记录已被 URL 覆盖的区间，避免域名/IP 重复抽。
        consumed: list[tuple[int, int]] = []
        if has_scheme:
            for m in _URL_RE.finditer(text):
                if has_more_chunks and m.end() == len(text):
                    consumed.append((m.start(), len(text)))
                    continue
                if m.end() < min_match_end:
                    consumed.append((m.start(), m.end()))
                    continue
                raw = m.group()
                cleaned = _strip_url_tail(raw)
                if not cleaned:
                    continue
                host = _host_from_url(cleaned)
                if not host or not _valid_url_host(host):
                    if "://[" in cleaned or "@[" in cleaned:
                        consumed.append((m.start(), m.start() + len(cleaned)))
                    continue
                if self._is_noise(cleaned, host, rules):
                    consumed.append((m.start(), m.start() + len(cleaned)))
                    continue
                consumed.append((m.start(), m.start() + len(cleaned)))
                # 明文 scheme：http / ws / mqtt（对应加密的 https / wss / mqtts）。
                is_cleartext = cleaned.lower().startswith(("http" + "://", "ws" + "://", "mqtt" + "://"))
                is_private = _host_is_private(host)
                collector.add(
                    cleaned,
                    "url",
                    make_evidence(_truncate(raw, rules.snippet_max), m.start()),
                    is_cleartext=is_cleartext,
                    is_private=is_private,
                )
                # ★ 同时把 URL 的 host 作为独立 domain/ip 端点产出。否则 URL 里的域名/IP
                #   永远拿不到 ICP/WHOIS/ASN 富化与归属 Lead（富化器只作用于 domain/ip）。
                host_snippet = _truncate(raw, rules.snippet_max)
                host_ip = _parse_ip(host)
                if host_ip is not None:
                    ip_str = str(host_ip)
                    if not _ip_in_noise_list(host_ip, rules.noise_ips):
                        collector.add(
                            ip_str,
                            "ip",
                            make_evidence(host_snippet, m.start()),
                            is_private=_ip_is_private(host_ip),
                        )
                        collector.mark_tier(ip_str, infra.domain_source_tier(location, bulk_len, context=self._tier_context))
                elif _looks_like_domain(host) and _url_host_tld_ok(host):
                    collector.add(
                        host,
                        "domain",
                        make_evidence(host_snippet, m.start()),
                    )
                    collector.mark_tier(host, infra.domain_source_tier(location, bulk_len, context=self._tier_context))

        if not has_dot:
            return

        # consumed 已按 URL 匹配顺序（start 升序、互不重叠）追加 → 用 bisect O(log n) 判定，
        # 不再对每个 IP/域名候选线性扫全部区间（密集样本上省下 O(URL×候选)）。
        # 2) IPv4（带可选端口）。
        for m in (_IPV4_RE.finditer(text) if allow_bare_ip else ()):
            if _pos_in_consumed(consumed, m.start()):
                continue
            if has_more_chunks and m.end() == len(text):
                continue
            if m.end() < min_match_end:
                continue
            ip_str = m.group(1)
            ip_obj = _parse_ipv4(ip_str)
            if ip_obj is None:
                continue
            # 裸 IP 去噪（C4）：首段/末段为 0、bogon/保留段（私网/回环/链路本地/保留/
            #   多播）、或公认占位/版本号 denylist（noise_ips：1.2.3.4 / 13.3.3.7 等）。
            #   URL 内的 IP 走上面 host 通道，不受此限。
            if ip_str in rules.noise_ips or _is_noise_bare_ip(ip_str):
                continue
            collector.add(
                ip_str,
                "ip",
                make_evidence(_truncate(m.group(), rules.snippet_max), m.start()),
                is_private=_ip_is_private(ip_obj),
            )
            # 同上：裸 IP 也标来源档（降档与 best_tier 救回共用同一入口）。
            collector.mark_tier(ip_str, infra.domain_source_tier(location, bulk_len, context=self._tier_context))

        # 3) 裸域名。
        for m in (_DOMAIN_RE.finditer(text) if allow_bare_domain else ()):
            if _pos_in_consumed(consumed, m.start()):
                continue
            if has_more_chunks and m.end() == len(text):
                continue
            if m.end() < min_match_end:
                continue
            raw_domain = m.group(1).rstrip(".")
            if not _looks_like_domain(raw_domain):
                continue
            domain = raw_domain.lower()
            if domain in excluded_bare_domains:
                continue
            # 裸域名走严格白名单（剔除与 JS 撞车的 TLD/代码词），把混合应用的海量误报压住。
            if not _is_strict_bare_domain(domain):
                continue
            if self._is_noise(domain, domain, rules):
                continue
            collector.add(
                domain,
                "domain",
                make_evidence(_truncate(m.group(), rules.snippet_max), m.start()),
            )
            collector.mark_tier(domain, infra.domain_source_tier(location, bulk_len, context=self._tier_context))

    # ------------------------------------------------------------------
    # 噪音过滤
    # ------------------------------------------------------------------

    def _is_noise(self, full: str, host: str, rules: _Rules) -> bool:
        low_full = full.lower()
        if low_full.startswith(("http://www.apple.com/dtds/", "https://www.apple.com/dtds/")):  # leak-scan: allow Apple PropertyList 标准 XML DTD 命名空间前缀
            return True
        for sub in rules.noise_substrings:
            if sub.lower() in low_full:
                return True
        if "://" in full and classify_dead_drop_url(full) is not None:
            return False
        host = host.lower().rstrip(".")
        for nh in rules.noise_hosts:
            if host == nh or host.endswith("." + nh):
                return True
        return False

    # ------------------------------------------------------------------
    # 采集 / IO 辅助
    # ------------------------------------------------------------------

    def _collect_so_paths(self, ctx: "AnalysisContext") -> tuple[list[str], set[str]]:
        """native_libs() + list_files() 中所有 .so（去重，保序）。"""
        seen: set[str] = set()
        duplicates: set[str] = set()
        out: list[str] = []
        for getter in (ctx.native_libs, ctx.list_files):
            try:
                items = list(getter())
            except Exception:
                logger.exception("[%s] 采集 .so 路径失败（%s）", self.name, getter.__name__)
                continue
            source_seen: set[str] = set()
            for p in items:
                if not isinstance(p, str):
                    continue
                if not p.lower().endswith(".so"):
                    continue
                if p in source_seen:
                    duplicates.add(p)
                source_seen.add(p)
                if p not in seen:
                    seen.add(p)
                    out.append(p)
        return out, duplicates

    def _is_resource_target(self, path: str, rules: _Rules, *, is_windows: bool = False) -> bool:
        low = path.replace("\\", "/").lower()
        if low.endswith(".so"):
            return False  # native 走单独通道
        ext = posixpath.splitext(low)[1]
        if is_windows:
            base = posixpath.basename(low)
            if base == ".env" or base.startswith(".env."):
                return True
            if ext in {
                ".toml", ".env", ".reg", ".inf", ".manifest", ".config", ".url",
                ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
            }:
                return True
            if low.startswith(("asar/", "pyi/")):
                return not (ext in _BINARY_EXTS and ext not in rules.resource_exts)
        if ext in rules.resource_exts:
            return True
        for d in rules.resource_dirs:
            if low.startswith(d.lower()):
                # 目录命中但属二进制类扩展（图片/字体/媒体/压缩等）→ 跳过文本扫描。
                if ext in _BINARY_EXTS and ext not in rules.resource_exts:
                    return False
                return True
        return False

    def _safe_read(self, ctx: "AnalysisContext", path: str) -> bytes | None:
        """读单个资源/native 文件为完整 bytes（**不截断**）。失败/非 bytes → None（不抛）。

        改前对 >8MB 文件截断到前 8MB 并 WARNING——反诈调证最忌漏端点/漏真 C2，大文件后段的
        端点直接丢、且 WARNING 吓新手。现改为返回完整 bytes，由 :meth:`_scan_bytes_chunked` /
        :meth:`_scan_native_bytes_chunked` 分块扫完整个文件（内存可控、不漏端点）。
        """
        try:
            data = ctx.read_file(path)
        except Exception:
            logger.exception("[%s] 读取文件失败，跳过：%s", self.name, path)
            return None
        if data is None:
            return None
        if not isinstance(data, (bytes, bytearray)):
            logger.warning("[%s] read_file 返回非 bytes，跳过：%s", self.name, path)
            return None
        return bytes(data)  # 不再截断：完整返回，扫描侧分块处理大文件

    @staticmethod
    def _detect_utf_bom(data: bytes) -> tuple[str, int, Literal["little", "big"]] | None:
        """Detect UTF-16/UTF-32 BOM as ``(encoding, unit_bytes, byteorder)``; UTF-8/plain stay None."""
        if data.startswith(b"\xff\xfe\x00\x00"):
            return ("utf-32-le", 4, "little")
        if data.startswith(b"\x00\x00\xfe\xff"):
            return ("utf-32-be", 4, "big")
        if data.startswith(b"\xff\xfe"):
            return ("utf-16-le", 2, "little")
        if data.startswith(b"\xfe\xff"):
            return ("utf-16-be", 2, "big")
        return None

    @staticmethod
    def _extend_to_delim_byte(view: memoryview, end: int) -> tuple[int, bool]:
        total = len(view)
        if end >= total:
            return total, True
        if end > 0 and view[end - 1] in _CHUNK_HARD_DELIMS:
            return end, True
        limit = min(total, end + _CHUNK_EXTEND_MAX_BYTES)
        for cursor in range(end, limit):
            if view[cursor] in _CHUNK_HARD_DELIMS:
                return cursor + 1, True
        if limit == total:
            return total, True
        return end, False

    @staticmethod
    def _extend_to_delim_utf(
        view: memoryview,
        body_start: int,
        end: int,
        width: int,
        byteorder: Literal["little", "big"],
    ) -> tuple[int, bool]:
        total = len(view)
        if end >= total:
            return total, True
        if end >= body_start + width:
            prev_unit = int.from_bytes(view[end - width : end], byteorder)
            if prev_unit in _CHUNK_HARD_DELIMS:
                return end, True
        max_ext = (_CHUNK_EXTEND_MAX_BYTES // width) * width
        limit = min(total, end + max_ext)
        for cursor in range(end, limit - width + 1, width):
            if int.from_bytes(view[cursor : cursor + width], byteorder) in _CHUNK_HARD_DELIMS:
                return cursor + width, True
        if limit == total:
            return total, True
        return end, False

    @staticmethod
    def _align_utf_offset(
        view: memoryview,
        body_start: int,
        pos: int,
        width: int,
        byteorder: Literal["little", "big"],
    ) -> int:
        body_len = len(view) - body_start
        rel = min(body_len, max(0, ((pos - body_start) // width) * width))
        if width == 2 and 2 <= rel < body_len:
            unit = int.from_bytes(view[body_start + rel - 2 : body_start + rel], byteorder)
            if 0xD800 <= unit <= 0xDBFF:
                rel -= 2
        return body_start + rel

    def _scan_utf_bom_resource(
        self,
        data: bytes,
        bom_spec: tuple[str, int, Literal["little", "big"]],
        location: str,
        collector: EndpointCollector,
        rules: _Rules,
        *,
        provenance: dict[str, str],
        locator_enabled: bool,
        mask_version_kind: str = "",
        allow_bare_ip: bool = True,
        allow_bare_domain: bool = True,
        blank_shortcut_url: str | None = None,
    ) -> bool:
        """Decode BOM-marked UTF-16/UTF-32 resources without copying the full buffer."""
        encoding, width, byteorder = bom_spec
        total_len = len(data)
        body_len = total_len - width
        if body_len % width != 0:
            logger.debug("[%s] BOM 文本字节长度未按 %d 对齐，计入读取失败：%s", self.name, width, location)
            return False
        prov = {**provenance, "encoding": encoding}
        unit = "decoded-text-codepoint" if locator_enabled else None
        view = memoryview(data)
        try:
            if body_len <= _CHUNK_THRESHOLD_BYTES:
                try:
                    text = bytes(view[width:total_len]).decode(encoding, errors="strict")
                except UnicodeDecodeError:
                    logger.debug("[%s] BOM 文本 %s 解码失败，计入读取失败：%s", self.name, encoding, location)
                    return False
                if text:
                    if blank_shortcut_url:
                        text = _blank_internet_shortcut_url(text, blank_shortcut_url)
                    if mask_version_kind:
                        from fxapk.analyzers._common import mask_windows_version_text

                        text = mask_windows_version_text(text, kind=mask_version_kind)
                    try:
                        self._scan_text(
                            text, "resource", location, collector, rules, bulk_len=0,
                            provenance=prov, offset_unit=unit, base_offset=0,
                            allow_bare_ip=allow_bare_ip, allow_bare_domain=allow_bare_domain,
                        )
                    except Exception:
                        logger.exception("[%s] 解析文件失败，跳过：%s", self.name, location)
                return True

            chunk_bytes = max(width * 2, (_SCAN_CHUNK_BYTES // width) * width)
            step_bytes = max(width * 2, ((_SCAN_CHUNK_BYTES - _SCAN_OVERLAP_BYTES) // width) * width)
            pos = width
            char_offset = 0
            prev_overlap_chars = 0
            while pos < total_len:
                raw_end = self._align_utf_offset(view, width, pos + chunk_bytes, width, byteorder)
                if raw_end <= pos:
                    raw_end = min(total_len, pos + width * 2)
                end, hit_delim = self._extend_to_delim_utf(view, width, raw_end, width, byteorder)
                is_final = end >= total_len
                if is_final or hit_delim:
                    next_pos = total_len if is_final else end
                    try:
                        text = bytes(view[pos:end]).decode(encoding, errors="strict")
                    except UnicodeDecodeError:
                        logger.debug("[%s] BOM 文本 %s 分块解码失败，计入读取失败：%s", self.name, encoding, location)
                        return False
                    prefix_chars = len(text)
                    overlap_chars = 0
                else:
                    next_pos = self._align_utf_offset(view, width, pos + step_bytes, width, byteorder)
                    if next_pos <= pos:
                        next_pos = end
                    try:
                        prefix_text = bytes(view[pos:next_pos]).decode(encoding, errors="strict")
                        overlap_text = (
                            bytes(view[next_pos:end]).decode(encoding, errors="strict")
                            if next_pos < end
                            else ""
                        )
                    except UnicodeDecodeError:
                        logger.debug("[%s] BOM 文本 %s 分块解码失败，计入读取失败：%s", self.name, encoding, location)
                        return False
                    text = prefix_text + overlap_text
                    prefix_chars = len(prefix_text)
                    overlap_chars = len(overlap_text)
                if text:
                    if blank_shortcut_url and char_offset == 0:
                        text = _blank_internet_shortcut_url(text, blank_shortcut_url)
                    if mask_version_kind:
                        from fxapk.analyzers._common import mask_windows_version_text

                        text = mask_windows_version_text(text, kind=mask_version_kind)
                    try:
                        self._scan_text(
                            text, "resource", location, collector, rules, bulk_len=0,
                            provenance=prov, offset_unit=unit, base_offset=char_offset,
                            min_match_end=prev_overlap_chars,
                            has_more_chunks=not is_final,
                            allow_bare_ip=allow_bare_ip,
                            allow_bare_domain=allow_bare_domain,
                        )
                    except Exception:
                        logger.exception("[%s] 分块扫描失败，跳过该块：%s", self.name, location)
                char_offset += prefix_chars
                prev_overlap_chars = overlap_chars
                pos = next_pos
            return True
        finally:
            view.release()

    @staticmethod
    def _decode_latin1(data: bytes) -> str:
        try:
            return data.decode("latin-1", errors="ignore")
        except Exception:  # latin-1 几乎不会抛，仅防御
            logger.exception("latin-1 解码失败")
            return ""

    # ------------------------------------------------------------------
    # 规则加载
    # ------------------------------------------------------------------

    def _load_rules(self) -> _Rules:
        data = load_rules(_RULES_NAME)

        noise_hosts: list[str] = list(_FALLBACK_NOISE_HOSTS)
        noise_subs: list[str] = list(_FALLBACK_NOISE_SUBSTRINGS)
        res_exts: list[str] = list(_FALLBACK_RESOURCE_EXTS)
        res_dirs: list[str] = list(_FALLBACK_RESOURCE_DIRS)
        snippet_max = _DEFAULT_SNIPPET_MAX
        noise_ips: list[str] = list(_FALLBACK_NOISE_IPS)

        if isinstance(data, dict):
            hosts = _as_str_list(data.get("noise_hosts"))
            if hosts:
                noise_hosts = hosts
            subs = _as_str_list(data.get("noise_substrings"))
            if subs:
                noise_subs = subs
            exts = _as_str_list(data.get("resource_extensions"))
            if exts:
                res_exts = [e if e.startswith(".") else "." + e for e in exts]
            dirs = _as_str_list(data.get("resource_dirs"))
            if dirs:
                res_dirs = [d if d.endswith("/") else d + "/" for d in dirs]
            ms = data.get("max_string_len")
            if isinstance(ms, int) and ms > 0:
                snippet_max = ms
            nips = _as_str_list(data.get("noise_ips"))
            if nips:
                noise_ips = nips
        else:
            logger.warning(
                "[%s] 规则顶层应为 dict，实际 %s；使用内置兜底",
                self.name,
                type(data).__name__,
            )

        return _Rules(
            noise_hosts=frozenset(h.lower().rstrip(".") for h in noise_hosts),
            noise_substrings=tuple(noise_subs),
            resource_exts=tuple(e.lower() for e in res_exts),
            resource_dirs=tuple(d.lower() for d in res_dirs),
            snippet_max=snippet_max,
            noise_ips=frozenset(ip.strip() for ip in noise_ips),
        )


# ---------------------------------------------------------------------------
# 模块级工具函数
# ---------------------------------------------------------------------------


def _is_strict_bare_domain(domain: str) -> bool:
    """裸域名的严格判定（在 _looks_like_domain 之上再收紧）。

    规则：末段属安全 TLD 白名单 + SLD(末段前一段)≥2 字符且非常见代码词 +
    首段不是反向包名根（com./cn./io. 等）。专治 JS 混合应用里 a.id / rect.top /
    f32.store / console.info 这类点分代码被误判为域名。
    """
    labels = domain.lower().split(".")
    if len(labels) < 2:
        return False
    if labels[-1] not in _SAFE_BARE_TLDS:
        return False
    sld = labels[-2]
    if len(sld) < 2 or sld in _CODE_WORDS:
        return False
    if labels[0] in _PACKAGE_ROOTS:
        return False
    return True


def _url_host_tld_ok(host: str) -> bool:
    """URL 派生 host 是否有**可信的 TLD**——专治 .so 里被截断的 URL 残片。

    ★实测理由（多份真样本）：native ASCII 串被按块切分时，``http://www.<词>...`` 会在中途断掉，
    留下 ``http://www.hortcut`` / ``http://www.years`` / ``http://www.wencodeuricomponent`` 这种残片。
    裸域名通道有 :func:`_is_strict_bare_domain` 的 TLD 白名单挡着，**URL 通道却没有**，于是
    ``http://www.任意小写词`` 都能派生出一个"域名端点"，还带着 tier=app 被判"建议调证"，直接污染调证清单。

    判据用 ``_COMMON_TLDS``（65 条，含 top/cc/info/me/online/xyz 等真 C2 常用 TLD）而**不用**更窄的
    ``_SAFE_BARE_TLDS``（36 条，缺 top/cc/info）——后者会把真 C2 误杀，与"宁可漏、不可造"里更该守的
    "不可误杀真线索"冲突。多段 host 只看末段。判定实现已收进单一真源
    :func:`fxapk.core.tld_policy.url_host_tld_ok`，此处仅委托。
    """
    return tld_policy.url_host_tld_ok(host)


def _looks_like_domain(domain: str) -> bool:
    """判定一个点分串是否像真实域名（而非文件名/类名/包名）。

    入参为原始大小写（用于识别 CamelCase 类名）。排除：
    - 文件名.扩展名（config.json / icon.png）
    - 纯数字 TLD
    - Java/Kotlin 全限定类名（末段 CamelCase，如 ...api.JPushInterface）
    - 反向域名包名（首段为 com/cn/org/net/io/android/androidx 且末段非合法 TLD）
    """
    if "." not in domain:
        return False

    labels = domain.split(".")
    last = labels[-1]
    last_low = last.lower()

    if last_low in _FILE_EXT_TLDS:
        return False
    if last.isdigit():
        return False
    if len(last) < 2:
        return False
    # 真实 TLD 全字母且全小写；末段含大写（CamelCase 类名）→ 非域名。
    if not last.isalpha():
        return False
    if any(ch.isupper() for ch in last):
        return False
    # 末段不是已知/常见 TLD 形态时，进一步排除明显的反向包名（首段是包名根）。
    if last_low not in _COMMON_TLDS:
        first = labels[0].lower()
        if first in _PACKAGE_ROOTS:
            return False
        # 任意一段以大写开头（典型类名/标识符）→ 非域名。
        if any(lbl[:1].isupper() for lbl in labels):
            return False
    return True

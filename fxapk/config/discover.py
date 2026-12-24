"""远程配置对象的**被动发现**：给定 URL，判它是否 App 疑似运行时拉取的远程配置对象。

纯离线、零网络：仅按 ``rules/remote_config.yaml`` 的对象存储/CDN host 家族 + 配置类后缀/路径做启发式分类。
判定口径（降噪）：
- host 命中对象存储/CDN 家族 → 入选（``object-storage-host``）；
- 非对象存储 host → 须**同时**命中配置类后缀 + 配置类路径（双证）才入选，避免把普通 ``*.json`` 端点当配置。

下载 + 多层解码在授权档（slice-1b）据发现清单执行，本模块只产候选、绝不联网。全程绝不抛（坏 URL → None）。
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import re
from urllib.parse import SplitResult, unquote, urlsplit

from fxapk.config.models import RemoteConfigCandidate
from fxapk.core.registry import load_rules

logger = logging.getLogger(__name__)

_RULES_NAME = "remote_config"

# 规则缺失/损坏时的兜底（保证无 YAML 也能发现主流对象存储；与 rules/remote_config.yaml 对齐）。
_FALLBACK_STORE_FAMILIES: dict[str, tuple[str, ...]] = {
    "aliyun-oss": (
        "*.oss-*.aliyuncs.com",
        "oss-*.aliyuncs.com",
        "*.oss-accelerate.aliyuncs.com",
        "*.oss-accelerate-overseas.aliyuncs.com",
    ),
    "tencent-cos": (
        "*.cos.*.myqcloud.com",
        "cos.*.myqcloud.com",
        "*.file.myqcloud.com",
        "*.cos.accelerate.myqcloud.com",
    ),
    "huawei-obs": ("*.obs.*.myhuaweicloud.com", "obs.*.myhuaweicloud.com"),
    "aws-s3": (
        "*.s3.amazonaws.com",
        "*.s3.*.amazonaws.com",
        "s3.amazonaws.com",  # leak-scan: allow AWS S3 path-style fallback pattern
        "s3.*.amazonaws.com",
        "*.s3.*.amazonaws.com.cn",
        "s3.*.amazonaws.com.cn",
    ),
    "qiniu": ("*.clouddn.com", "*.qiniucdn.com", "*.qbox.me", "*.qnssl.com"),
    "upyun": ("*.b0.upaiyun.com", "*.upaiyun.com", "*.upcdn.net"),  # leak-scan: allow Upyun fallback family
    "cloudflare-r2": ("*.r2.cloudflarestorage.com", "*.r2.dev"),
    "baidu-bos": ("*.*.bcebos.com", "*.bcebos.com"),
    "ctyun-zos": ("*.*.zos.ctyun.cn", "*.zos.ctyun.cn"),
    "volcengine-tos": ("*.tos-*.volces.com", "tos-*.volces.com"),
    "kingsoft-ks3": ("*.ks3-*.ksyuncs.com", "ks3-*.ksyuncs.com", "*.ks3-*.ksyun.com", "ks3-*.ksyun.com"),
}
_FALLBACK_CONFIG_EXTS: tuple[str, ...] = (
    ".dat", ".json", ".bin", ".conf", ".cfg", ".config", ".data", ".db", ".enc", ".txt", ".key",
)
_FALLBACK_CONFIG_PATH_HINTS: tuple[str, ...] = ("/config", "/conf/", "/appconfig", "/settings")

# 代码/文本托管死信箱判定（MITRE T1481.001）：严格排除文档、许可证、viewer 与知名开源 SDK 仓库。
_DOC_FILE_STEMS: frozenset[str] = frozenset({
    "readme", "license", "copying", "notice", "changelog", "changes",
    "contributing", "code_of_conduct", "security", "authors", "patents",
    "third_party_notices", "history", "install",
})
_DOC_DIR_NAMES: frozenset[str] = frozenset({"doc", "docs", "documentation"})
_DOC_EXTS: tuple[str, ...] = (".md", ".markdown", ".rst", ".adoc")
_STATIC_ASSET_EXTS: tuple[str, ...] = (
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".css", ".woff", ".woff2", ".ttf", ".otf",
    ".mp3", ".mp4", ".webm", ".apk", ".so", ".zip", ".pdf",
)
_NON_RAW_GIT_REFS: frozenset[str] = frozenset({
    "blob", "tree", "wiki", "issues", "pull", "pulls", "commits", "releases", "compare",
})
_GENERIC_SDK_ORGS: frozenset[str] = frozenset({
    "google", "googleapis", "android", "androidx", "apache", "square", "jetbrains",
    "kotlin", "facebook", "meta", "microsoft", "apple", "vuejs", "reactjs",
    "flutter", "dart-lang", "dcloudio", "bumptech", "reactivex", "grpc",
    "openssl", "curl", "python", "nodejs",
})
_TELEGRAPH_RESERVED_SLUGS: frozenset[str] = frozenset({
    "api", "about", "privacy", "terms", "faq", "help", "login",
    "robots.txt", "favicon.ico", "index.html", "file", "upload",
})
_UPYUN_PORTAL_HOSTS: frozenset[str] = frozenset({
    "upaiyun.com",
    "www.upaiyun.com",  # leak-scan: allow Upyun portal host deny-list
    "console.upaiyun.com",  # leak-scan: allow Upyun portal host deny-list
    "api.upaiyun.com",  # leak-scan: allow Upyun portal host deny-list
    "docs.upaiyun.com",  # leak-scan: allow Upyun portal host deny-list
    "help.upaiyun.com",  # leak-scan: allow Upyun portal host deny-list
})
_MAX_URL_LEN = 4096
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_GIST_ID_RE = re.compile(r"^[0-9A-Za-z_-]{6,64}$")
_PASTE_ID_RE = re.compile(r"^[0-9A-Za-z]{4,32}$")
_R2_JURISDICTIONS: frozenset[str] = frozenset({"eu", "fedramp"})
_PATH_STYLE_STORE_RES: dict[str, re.Pattern[str]] = {
    "aliyun-oss": re.compile(r"^oss-[a-z0-9-]+\.aliyuncs\.com$"),
    "tencent-cos": re.compile(r"^cos\.[a-z0-9-]+\.myqcloud\.com$"),
    "huawei-obs": re.compile(r"^obs[.-][a-z0-9-]+\.myhuaweicloud\.com$"),
    "aws-s3": re.compile(r"^s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com(?:\.cn)?$"),
    # 区域端点只有一段区域标签（``<区域>.bcebos.com``）；多一段即虚拟主机式 ``<桶>.<区域>.bcebos.com``。
    "baidu-bos": re.compile(r"^[a-z0-9-]+\.bcebos\.com$"),
    "ctyun-zos": re.compile(r"^[a-z0-9-]+\.zos\.ctyun\.cn$"),
    "volcengine-tos": re.compile(r"^tos-(?:s3-)?[a-z0-9-]+\.volces\.com$"),
    "kingsoft-ks3": re.compile(r"^ks3-[a-z0-9-]+\.ksyun(?:cs)?\.com$"),
}
_DEFAULT_RULES_CACHE: DiscoveryRules | None = None


def parse_http_url_safe(url: str) -> tuple[SplitResult, str, list[str]] | None:
    """共享 HTTP(S) URL 卫生校验：长度、可打印字符、无 userinfo、有效端口/DNS 标签与无路径穿越段。"""
    if (
        not isinstance(url, str)
        or not url
        or len(url) > _MAX_URL_LEN
        or not url.isprintable()
        or any(ch.isspace() for ch in url)
    ):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https"):
            return None
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            return None
        port = parsed.port
        if port is not None and not (1 <= port <= 65535):
            return None
    except ValueError:
        return None

    raw_host = (parsed.hostname or "").lower()
    host = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not host or len(host) > 253:
        return None
    if ":" in host:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return None
    else:
        labels = host.split(".")
        if len(labels) < 2 or not all(_DNS_LABEL_RE.fullmatch(lbl) for lbl in labels):
            return None

    decoded_segments: list[str] = []
    for seg in (parsed.path or "").split("/"):
        if not seg:
            continue
        dec = unquote(seg)
        if (
            seg in (".", "..")
            or dec in (".", "..")
            or "/" in dec
            or "\\" in dec
            or not dec.isprintable()
        ):
            return None
        decoded_segments.append(dec)
    return parsed, host, decoded_segments


def _default_rules() -> "DiscoveryRules":
    global _DEFAULT_RULES_CACHE
    if _DEFAULT_RULES_CACHE is None:
        _DEFAULT_RULES_CACHE = DiscoveryRules.load()
    return _DEFAULT_RULES_CACHE


def _is_doc_or_license_path(segments: list[str]) -> bool:
    """路径是否明显指向 README/LICENSE/文档文件（避免把开源库文档误当死信箱）。"""
    if not segments:
        return True
    low_segs = [seg.lower() for seg in segments]
    leaf = low_segs[-1]
    stem = leaf.split(".", 1)[0]
    if stem in _DOC_FILE_STEMS:
        return True
    if any(seg in _DOC_DIR_NAMES for seg in low_segs[:-1]) and leaf.endswith(_DOC_EXTS):
        return True
    if leaf.endswith(_DOC_EXTS) and len(low_segs) == 1:
        return True
    return False


def _is_static_asset_path(segments: list[str]) -> bool:
    """路径末段是否为常见静态资源后缀（避免图片/字体/音视频/归档占满候选或触发调证）。"""
    return bool(segments) and segments[-1].lower().endswith(_STATIC_ASSET_EXTS)


def _is_path_style_storage(host: str, kind: str) -> bool:
    """对象存储 host 是否为 path-style 端点（要求 URL 路径至少包含 /<bucket>/<key>）。"""
    if kind == "cloudflare-r2" and host.endswith(".r2.cloudflarestorage.com"):
        prefix = host[: -len(".r2.cloudflarestorage.com")]
        labels = [lbl for lbl in prefix.split(".") if lbl]
        if len(labels) >= 2 and labels[-1] in _R2_JURISDICTIONS:
            labels = labels[:-1]
        return len(labels) == 1
    pat = _PATH_STYLE_STORE_RES.get(kind)
    return pat is not None and pat.fullmatch(host) is not None


def _classify_dead_drop_parsed(
    host: str, segments: list[str], rules: "DiscoveryRules | None" = None
) -> str | None:
    if not segments:
        return None

    # 1) raw.githubusercontent.com/<user>/<repo>/<ref>/<path...>
    if host == "raw.githubusercontent.com":
        if len(segments) < 4:
            return None
        if segments[0].lower() in _GENERIC_SDK_ORGS:
            return None
        if segments[2].lower() in _NON_RAW_GIT_REFS:
            return None
        if _is_doc_or_license_path(segments[3:]):
            return None
        return "github-raw"

    # 2) gist.githubusercontent.com/<user>/<gist_id>/raw(/...)
    if host == "gist.githubusercontent.com":
        if len(segments) < 3 or segments[2].lower() != "raw":
            return None
        if segments[0].lower() in _GENERIC_SDK_ORGS:
            return None
        if not _GIST_ID_RE.fullmatch(segments[1]):
            return None
        if len(segments) >= 4 and _is_doc_or_license_path(segments[3:]):
            return None
        return "github-gist"

    # 3) gitee.com/<user>/<repo>/raw/<ref>/<path...>
    if host in ("gitee.com", "www.gitee.com"):
        if len(segments) < 5 or segments[2].lower() != "raw":
            return None
        if segments[0].lower() in _GENERIC_SDK_ORGS:
            return None
        if segments[3].lower() in _NON_RAW_GIT_REFS:
            return None
        if _is_doc_or_license_path(segments[4:]) or _is_static_asset_path(segments[4:]):
            return None
        return "gitee-raw"

    # 4) telegra.ph/<non_trivial_slug>
    if host == "telegra.ph":
        if len(segments) != 1:
            return None
        slug = segments[0]
        low_slug = slug.lower()
        if (
            len(slug) < 4
            or slug.startswith(".")
            or low_slug in _TELEGRAPH_RESERVED_SLUGS
            or low_slug.endswith(_STATIC_ASSET_EXTS)
            or not any(ch.isalnum() for ch in slug)
        ):
            return None
        return "telegraph"

    # 5) pastebin.com/raw/<paste_id>
    if host in ("pastebin.com", "www.pastebin.com"):
        if len(segments) == 2 and segments[0].lower() == "raw" and _PASTE_ID_RE.fullmatch(segments[1]):
            return "pastebin-raw"
        return None

    # 6) 对象存储显式对象路径（虚拟主机式与 path-style）
    if host in _UPYUN_PORTAL_HOSTS:
        return None
    active_rules = rules if rules is not None else _default_rules()
    kind = _store_kind(host, active_rules.families)
    if kind is None:
        return None
    if _is_path_style_storage(host, kind):
        if len(segments) < 2:
            return None
        key_segments = segments[1:]
    else:
        key_segments = segments
    if _is_doc_or_license_path(key_segments) or _is_static_asset_path(key_segments):
        return None
    return kind


def classify_dead_drop_url(url: str, rules: "DiscoveryRules | None" = None) -> str | None:
    """识别具体用户/仓库/对象的死信箱解析器 URL（MITRE T1481.001）。

    命中返回平台/对象存储类型标识（``github-raw`` / ``github-gist`` / ``gitee-raw`` /
    ``telegraph`` / ``pastebin-raw`` / ``aliyun-oss`` / ``tencent-cos`` / ``huawei-obs`` /
    ``qiniu`` / ``upyun`` / ``aws-s3`` / ``cloudflare-r2`` / ``baidu-bos`` / ``ctyun-zos`` /
    ``volcengine-tos`` / ``kingsoft-ks3``）；否则返回 ``None``。
    严格拒绝裸仓库/主页、``/blob/`` HTML 预览页、README/LICENSE/docs 文档与常见开源 SDK 链接。
    绝不抛。
    """
    safe = parse_http_url_safe(url)
    if safe is None:
        return None
    _parsed, host, segments = safe
    return _classify_dead_drop_parsed(host, segments, rules)


class DiscoveryRules:
    """加载后的发现规则（host 家族 + 配置后缀 + 路径线索），规则缺失时回落内置兜底。"""

    def __init__(
        self,
        families: dict[str, tuple[str, ...]],
        exts: tuple[str, ...],
        path_hints: tuple[str, ...],
    ) -> None:
        self.families = families
        self.exts = exts
        self.path_hints = path_hints

    @classmethod
    def load(cls) -> "DiscoveryRules":
        rules = load_rules(_RULES_NAME)
        if not isinstance(rules, dict):
            return cls(_FALLBACK_STORE_FAMILIES, _FALLBACK_CONFIG_EXTS, _FALLBACK_CONFIG_PATH_HINTS)
        families = _families_from_rules(rules.get("store_families")) or _FALLBACK_STORE_FAMILIES
        exts = _str_tuple(rules.get("config_object_exts")) or _FALLBACK_CONFIG_EXTS
        hints = _str_tuple(rules.get("config_path_hints")) or _FALLBACK_CONFIG_PATH_HINTS
        return cls(families, exts, hints)


def _families_from_rules(value: object) -> dict[str, tuple[str, ...]]:
    """把 YAML 的 ``{family: [patterns]}`` 规范成 ``{str: tuple[str]}``；坏结构 → 空 dict（回落兜底）。"""
    if not isinstance(value, dict):
        return {}
    out: dict[str, tuple[str, ...]] = {}
    for kind, patterns in value.items():
        if isinstance(kind, str) and (pats := _str_tuple(patterns)):
            out[kind] = pats
    return out


def _str_tuple(value: object) -> tuple[str, ...]:
    """把 YAML 列表规范成非空字符串元组（小写化留给调用方，此处只清洗类型）。"""
    if not isinstance(value, list):
        return ()
    return tuple(v for v in value if isinstance(v, str) and v)


def _store_kind(host: str, families: dict[str, tuple[str, ...]]) -> str | None:
    """host（已小写）命中的对象存储/CDN 家族名；不命中 → None。"""
    if host in _UPYUN_PORTAL_HOSTS:
        return None
    for kind, patterns in families.items():
        if any(fnmatch.fnmatch(host, pat) for pat in patterns):
            return kind
    return None


def classify_config_url(
    url: str, source_ref: str, rules: DiscoveryRules
) -> RemoteConfigCandidate | None:
    """判单个 URL 是否远程配置对象候选；不是 / 坏 URL → None。绝不抛。

    对象存储/CDN host → 入选；否则须配置后缀 + 配置路径双证。``reasons`` 记全部命中依据。
    """
    safe = parse_http_url_safe(url)
    if safe is None:
        return None
    parsed, host, segments = safe
    path = parsed.path or ""
    low_path = path.lower()

    reasons: list[str] = []
    dead_drop_kind = _classify_dead_drop_parsed(host, segments, rules)
    store_kind = _store_kind(host, rules.families)
    if store_kind and _is_static_asset_path(segments):
        store_kind = None
    if store_kind:
        reasons.append("object-storage-host")
    if dead_drop_kind:
        reasons.append("dead-drop-url")
    has_ext = any(low_path.endswith(ext) for ext in rules.exts)
    has_hint = any(hint in low_path for hint in rules.path_hints)
    if has_ext:
        reasons.append("config-like-ext")
    if has_hint:
        reasons.append("config-like-path")

    # 判定：死信箱/对象存储入选；其余 host 须后缀 + 路径双证（降噪）。
    kind = dead_drop_kind or store_kind
    if kind is None and not (has_ext and has_hint):
        return None
    return RemoteConfigCandidate(
        url=url,
        host=host,
        store_kind=kind or "http",
        object_path=path,
        reasons=tuple(reasons),
        source_ref=source_ref,
    )


__all__ = [
    "DiscoveryRules",
    "classify_config_url",
    "classify_dead_drop_url",
    "parse_http_url_safe",
]

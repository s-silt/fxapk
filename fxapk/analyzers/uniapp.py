"""Offline bounded UniApp / DCloud APK static analyzer.

Inspects only ``assets/apps/__UNI__*/www/`` structure and its static config/service
artifacts (``manifest.json``, ``app-service.js``, ``__uniappservice.html``) under
separate file-count, per-file-byte, and total-byte budgets.

Budget: reads go only through the opt-in ``BoundedReadContext`` capability. Gates use
the original ZIP declaration (``original_declared_size``, never a prefetched length) and
``read_file_bounded`` caps the decode at min(per-file bound, remaining total bound),
including cache hits, prefetch and isolated-worker reads. Contexts without the
capability fail closed with an explicit ``read_failed`` gap.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from fxapk.analyzers._common import EndpointCollector
from fxapk.config.discover import DiscoveryRules, classify_dead_drop_url
from fxapk.core import infra
from fxapk.core.context import BoundedReadContext, iter_dex_records
from fxapk.core.observations import DexStringRecord
from fxapk.core.file_read import FILE_READ_FAILURE_REASONS
from fxapk.core.json_contract import reject_nonfinite_json_constant
from fxapk.core.models import (
    ADVICE_INVESTIGATE,
    AnalyzerResult,
    Confidence,
    Evidence,
    Lead,
    LeadCategory,
)
from fxapk.core.registry import BaseAnalyzer
from fxapk.core.textutil import (
    host_is_private,
    parse_ipv4,
    strip_url_tail,
    truncate,
    valid_url_host,
)

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

MAX_FILES = 32
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 4 * 1024 * 1024
MAX_JSON_NODES = 10_000
MAX_LITERAL_LEN = 4096
MAX_APPIDS = 64
MAX_PROVIDERS = 128
MAX_GAPS = 64
MAX_ID_LEN = 128
MAX_LOCATION_LEN = 256
_EXTRACTOR = "uniapp-v1"
_OFFSET_UNIT = "decoded-text-codepoint"

_UNIAPP_TARGET_RE = re.compile(
    r"assets/apps/(__UNI__[A-Za-z0-9_-]+)/www/(manifest\.json|app-service\.js|__uniappservice\.html)"
)
_UNIAPP_DIR_RE = re.compile(r"assets/apps/(__UNI__[A-Za-z0-9_-]+)/www(?:/|\Z)")
_IOS_UNIAPP_TARGET_RE = re.compile(
    r"(?:(?:Payload/)?[^/]+\.app/)?Pandora/apps/(__UNI__[A-Za-z0-9_-]+)/www/(manifest\.json|app-service\.js|__uniappservice\.html)"
)
_IOS_UNIAPP_DIR_RE = re.compile(
    r"(?:(?:Payload/)?[^/]+\.app/)?Pandora/apps/(__UNI__[A-Za-z0-9_-]+)/www(?:/|\Z)"
)
_APPID_RE = re.compile(r"__UNI__[A-Za-z0-9_-]+")
_HOST_RE = re.compile(r"[a-z0-9.:-]+")

# uni-app x（UTS 编译至 Kotlin/DEX，无传统 assets/apps/__UNI__/www/）DEX 识别标记与提取模式。
_UNIAPPX_DEX_MARKER_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_$.])(?:io\.dcloud\.uniapp(?:\.|$|[^A-Za-z0-9_])"
    r"|io\.dcloud\.uts(?:\.|$|[^A-Za-z0-9_])|uts\.sdk\.)"
    r"|(?<![A-Za-z0-9_/$])L(?:io/dcloud/uniapp/|io/dcloud/uts/|uts/sdk/))"
)
_UNIAPPX_APPID_RE = re.compile(r"(?<![A-Za-z0-9_])(__UNI__[0-9A-Fa-f]{6,})(?![A-Za-z0-9_])")
_UNICLOUD_SPACE_RE = re.compile(r"(?<![A-Za-z0-9_-])(mp-[0-9a-fA-F-]{36})(?![A-Za-z0-9_-])")
_UTS_MODULE_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_/$])Luts/sdk/modules/|(?<![A-Za-z0-9_$.])uts\.sdk\.modules\.)([A-Za-z0-9_$-]{2,128})"
)
_DEX_URL_RE = re.compile(r"""(?<![A-Za-z0-9_])(?:https?|wss?)://[^\s'"`<>()\[\]{}\\^|]{4,}""", re.IGNORECASE)
_DEX_URL_SPLIT_RE = re.compile(r"[,;](?=(?:https?|wss?)://)", re.IGNORECASE)
_MAX_DEX_STRINGS = 1_000_000
_MAX_DEX_URLS = 512
_MAX_DEX_URL_INSPECTIONS = 2048
_MAX_DEX_URL_RAW_SCAN = 32_768
_MAX_DEX_URL_OCCURRENCES = 8
_DEX_URL_TAIL_CHARS = ".,;:'\")]}>”’、，。； \t\r\n"
_MAX_DEX_URL_DUP_OCCURRENCES = 512
_MAX_DEX_URL_LEN = 2048
_UNICLOUD_DCLOUD_DOMAIN = "dcloud.net.cn"
_UNICLOUD_DCLOUD_PREFIXES = ("unicloud-", "tcb-", "fc-", "mp-")
_DCLOUD_RECIPIENT = "数字天堂（北京）网络技术有限公司（DCloud）"
_DCLOUD_EVIDENCE: tuple[str, ...] = (
    "向数字天堂（北京）网络技术有限公司（DCloud）调取该 uni-app x AppID 对应的开发者账号实名认证（KYC）信息、绑定手机与邮箱",
    "调取该应用的云打包构建记录、uniCloud 空间绑定关系及涉案时段操作 IP 日志",
)

_URL_LITERAL_RE = re.compile(
    r"""(?P<q>['"])(?P<url>(?:https?|wss?)://[^\s'"`<>\\]{4,2048})(?P=q)"""
)
_XMLNS_PREFIX_RE = re.compile(r"(?<![\w:.-])xmlns(?::[A-Za-z_][\w.-]*)?\s*=\s*\Z")
_XMLNS_LOOKBACK = 96
# Only structured provider contexts: uniCloud.init({...}) and uni.<provider api>({...}).
_PROVIDER_CALL_RE = re.compile(
    r"""(?<![\w$.])(?P<kind>uniCloud\.init|uni\.(?:login|getProvider|requestPayment|share|"""
    r"""subscribePush|getUserInfo|getUserProfile))\s*\(\s*\{(?P<body>[^{}]{0,512})\}"""
)
_KV_STR_RE = re.compile(
    r"""(?<![\w$.'"])(?P<q>['"]?)(?P<k>provider|spaceId|clientId|appid|appId|channel|"""
    r"""appkey|appKey|apikey|apiKey|appsecret|appSecret|secret|clientsecret|clientSecret|token|key)(?P=q)"""
    r"""\s*:\s*(?P<vq>['"])(?P<v>[A-Za-z0-9_.+/=-]{2,128})(?P=vq)"""
)

_PROVIDER_SECTIONS = frozenset(
    {
        "sdkConfigs",
        "oauth",
        "payment",
        "push",
        "share",
        "maps",
        "ad",
        "unipush",
        "uniCloud",
        "dcloud",
    }
)
_SAFE_ID_KEYS = frozenset(
    {
        "provider",
        "appid",
        "appId",
        "spaceId",
        "clientId",
        "channel",
        "merchantId",
        "projectId",
        "appkey",
        "appKey",
        "apikey",
        "apiKey",
        "appsecret",
        "appSecret",
        "secret",
        "clientsecret",
        "clientSecret",
        "token",
        "key",
    }
)
_SAFE_ID_KEYS_LOWER = frozenset(k.lower() for k in _SAFE_ID_KEYS)
_JS_EXTRA_PROVIDER_KEYS = frozenset(
    {"appkey", "apikey", "appsecret", "secret", "clientsecret", "token", "key"}
)


def _is_safe_text(text: str) -> bool:
    """Reject controls, format chars, surrogates, private-use, unassigned and line separators."""
    return text.isprintable()


def _is_unicloud_host(host: str) -> bool:
    """Match verified uniCloud service hosts or exact ``unicloud`` subdomain labels only."""
    if host == "bspapp.com" or host.endswith(".bspapp.com"):
        return True
    if host.endswith("." + _UNICLOUD_DCLOUD_DOMAIN):
        sub_labels = host[: -len(_UNICLOUD_DCLOUD_DOMAIN) - 1].split(".")
        return "unicloud" in sub_labels or sub_labels[0].startswith(_UNICLOUD_DCLOUD_PREFIXES)
    labels = host.split(".")
    return len(labels) >= 2 and "unicloud" in labels[:-1]


def _iter_dex_url_segments(text: str) -> Iterator[tuple[int, int]]:
    """Lazily yield trimmed ``(start, end)`` index spans for scheme-delimited URL segments."""
    for match in _DEX_URL_RE.finditer(text):
        seg_start, m_end = match.start(), match.end()
        for sep in _DEX_URL_SPLIT_RE.finditer(text, seg_start, m_end):
            t_end = sep.start()
            while t_end > seg_start and text[t_end - 1] in _DEX_URL_TAIL_CHARS:
                t_end -= 1
            if t_end > seg_start:
                yield seg_start, t_end
            seg_start = sep.end()
        t_end = m_end
        while t_end > seg_start and text[t_end - 1] in _DEX_URL_TAIL_CHARS:
            t_end -= 1
        if t_end > seg_start:
            yield seg_start, t_end


def _iter_dex_url_candidates(text: str, coverage: dict[str, int] | None = None) -> Iterator[str]:
    """Lazily yield complete delimiter-bounded URLs without materializing full split lists."""
    for seg_start, t_end in _iter_dex_url_segments(text):
        if t_end - seg_start > _MAX_DEX_URL_LEN:
            if coverage is not None:
                coverage["items_omitted"] += 1
            continue
        cleaned = strip_url_tail(text[seg_start:t_end])
        if cleaned:
            yield cleaned


def _looks_encrypted_or_binary(raw: bytes) -> bool:
    if not raw:
        return False
    if b"\x00" in raw:
        return True
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return True
    sample = text[:1024]
    if not sample:
        return False
    ctrl = sum(1 for ch in sample if ord(ch) < 32 and ch not in ("\n", "\r", "\t"))
    return (ctrl / len(sample)) > 0.05


def _append_gap(
    gaps: list[dict[str, str]],
    path: str,
    reason: str,
    detail: str,
    coverage: dict[str, int] | None = None,
) -> None:
    if len(gaps) >= MAX_GAPS:
        if coverage is not None:
            coverage["gaps_omitted"] = coverage.get("gaps_omitted", 0) + 1
        return
    gaps.append(
        {
            "path": truncate(path, MAX_LOCATION_LEN),
            "reason": reason,
            "detail": truncate(detail, 160),
        }
    )


def _sanitize_url(raw_url: str) -> tuple[str, str, str] | None:
    """Normalize a bounded URL literal while preserving full path/query and rejecting unsafe/userinfo URLs."""
    url = raw_url.strip()
    if (
        not url
        or len(url) > MAX_LITERAL_LEN
        or not _is_safe_text(url)
        or any(ch.isspace() for ch in url)
    ):
        return None
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https", "ws", "wss"):
            return None
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            return None
        host = (parsed.hostname or "").strip().lower()
        port = parsed.port
        if port is not None and not (1 <= port <= 65535):
            return None
    except ValueError:
        return None
    if not host or not _HOST_RE.fullmatch(host) or not valid_url_host(host):
        return None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    query = f"?{parsed.query}" if parsed.query else ""
    sanitized = f"{scheme}://{netloc}{parsed.path}{query}"
    return sanitized, scheme, host


def _record_url(
    collector: EndpointCollector,
    raw_url: str,
    location: str,
    provenance: dict[str, str],
    locator: dict[str, Any] | None,
) -> int:
    parsed = _sanitize_url(raw_url)
    if parsed is None:
        return 0
    sanitized_url, scheme, host = parsed
    is_clear = scheme in ("http", "ws")
    is_priv = host_is_private(host)
    ev = Evidence(
        source="uniapp",
        location=truncate(location, MAX_LOCATION_LEN),
        snippet=truncate(sanitized_url, 160),
        provenance=dict(provenance),
        locator=dict(locator or {}),
    )
    collector.add(sanitized_url, "url", ev, is_cleartext=is_clear, is_private=is_priv)
    kind = "ip" if parse_ipv4(host) is not None else "domain"
    collector.add(host, kind, ev, is_cleartext=is_clear, is_private=is_priv)
    return 1


def _add_provider(
    providers: list[dict[str, str]],
    coverage: dict[str, int],
    record: dict[str, str],
) -> None:
    if len(providers) >= MAX_PROVIDERS:
        coverage["items_omitted"] += 1
        return
    providers.append(record)


def _scan_manifest(
    path: str,
    raw: bytes,
    collector: EndpointCollector,
    appids: list[dict[str, str]],
    providers: list[dict[str, str]],
    gaps: list[dict[str, str]],
    coverage: dict[str, int],
    provenance: dict[str, str],
    locator_enabled: bool,
) -> int:
    if _looks_encrypted_or_binary(raw):
        _append_gap(gaps, path, "encrypted", "non-utf8 or binary manifest.json", coverage)
        coverage["content_truncated"] += 1
        return 0
    try:
        tree = json.loads(raw.decode("utf-8-sig"), parse_constant=reject_nonfinite_json_constant)
    except (ValueError, UnicodeError, RecursionError):
        _append_gap(gaps, path, "truncated", "invalid or truncated manifest.json", coverage)
        coverage["content_truncated"] += 1
        return 0
    if not isinstance(tree, dict):
        _append_gap(gaps, path, "truncated", "manifest.json root is not an object", coverage)
        coverage["content_truncated"] += 1
        return 0

    raw_id = tree.get("id")
    if isinstance(raw_id, str):
        cleaned_id = raw_id.strip()
        if _APPID_RE.fullmatch(cleaned_id):
            if len(cleaned_id) > MAX_ID_LEN:
                _append_gap(
                    gaps,
                    f"{path}#/id",
                    "over_budget",
                    f"manifest appid length {len(cleaned_id)} exceeds bound {MAX_ID_LEN}",
                    coverage,
                )
            elif len(appids) < MAX_APPIDS:
                appids.append(
                    {
                        "appid": cleaned_id,
                        "source": "manifest",
                        "location": f"{path}#/id",
                    }
                )
            else:
                coverage["items_omitted"] += 1

    endpoints_added = 0
    partial = False
    if tree.get("encrypt") or tree.get("encrypted"):
        _append_gap(gaps, path, "encrypted", "manifest declares encryption", coverage)
        partial = True
    visited = 1  # root
    # Lazy DFS over child iterators: node and pointer-length limits are checked before
    # any child pointer string or child frame is built.
    frames: list[tuple[str, Iterator[tuple[Any, Any]], str, bool]] = [
        ("", iter(tree.items()), "", True)
    ]
    while frames:
        pointer, children, provider_ctx, is_dict = frames[-1]
        try:
            key, item = next(children)
        except StopIteration:
            frames.pop()
            continue
        if visited >= MAX_JSON_NODES:
            _append_gap(gaps, path, "over_budget", "json node limit reached", coverage)
            partial = True
            break
        visited += 1

        budget = MAX_LOCATION_LEN - len(path) - 2 - len(pointer)
        if is_dict:
            if not isinstance(key, str):
                continue
            if len(key) > budget:
                _append_gap(gaps, f"{path}#{pointer}", "over_budget", "json pointer length bound", coverage)
                partial = True
                continue
            if not _is_safe_text(key):
                _append_gap(gaps, f"{path}#{pointer}", "unsafe_text", "json key has unsafe characters", coverage)
                partial = True
                continue
            token = key.replace("~", "~0").replace("/", "~1")
        else:
            token = str(key)
        if len(token) > budget:
            _append_gap(gaps, f"{path}#{pointer}", "over_budget", "json pointer length bound", coverage)
            partial = True
            continue
        next_ptr = f"{pointer}/{token}"

        next_provider = provider_ctx
        if is_dict:
            if key in _PROVIDER_SECTIONS:
                next_provider = key
            elif provider_ctx in _PROVIDER_SECTIONS and isinstance(item, dict):
                next_provider = f"{provider_ctx}.{key}"
            if (
                next_provider
                and key.lower() in _SAFE_ID_KEYS_LOWER
                and isinstance(item, str)
                and item.strip()
            ):
                ident = item.strip()
                if len(next_provider) > MAX_ID_LEN or len(ident) > MAX_ID_LEN:
                    _append_gap(
                        gaps,
                        f"{path}#{next_ptr}",
                        "over_budget",
                        f"provider identifier exceeds bound {MAX_ID_LEN}",
                        coverage,
                    )
                elif not _is_safe_text(ident):
                    _append_gap(
                        gaps, f"{path}#{next_ptr}", "unsafe_text", "provider identifier has unsafe characters", coverage
                    )
                else:
                    _add_provider(
                        providers,
                        coverage,
                        {
                            "provider": next_provider,
                            "identifier": ident,
                            "location": f"{path}#{next_ptr}",
                        },
                    )

        if isinstance(item, dict):
            frames.append((next_ptr, iter(item.items()), next_provider, True))
        elif isinstance(item, list):
            frames.append((next_ptr, enumerate(item), next_provider, False))
        elif isinstance(item, str) and any(
            s in item for s in ("http://", "https://", "ws://", "wss://")
        ):
            endpoints_added += _record_url(
                collector,
                item,
                f"{path}#{next_ptr}",
                provenance,
                {"json_pointer": next_ptr} if locator_enabled else None,
            )
    if partial:
        coverage["content_truncated"] += 1
    return endpoints_added


def _scan_static_text(
    path: str,
    raw: bytes,
    collector: EndpointCollector,
    providers: list[dict[str, str]],
    gaps: list[dict[str, str]],
    coverage: dict[str, int],
    provenance: dict[str, str],
    locator_enabled: bool,
) -> int:
    if _looks_encrypted_or_binary(raw):
        _append_gap(gaps, path, "encrypted", "non-utf8 or binary payload", coverage)
        coverage["content_truncated"] += 1
        return 0
    text = raw.decode("utf-8-sig")
    endpoints_added = 0
    for match in _URL_LITERAL_RE.finditer(text):
        start = match.start()
        if _XMLNS_PREFIX_RE.search(text, max(0, start - _XMLNS_LOOKBACK), start):
            continue
        offset = match.start("url")
        endpoints_added += _record_url(
            collector,
            match.group("url"),
            f"{path}@{offset}",
            provenance,
            {"char_offset": offset, "offset_unit": _OFFSET_UNIT} if locator_enabled else None,
        )
    for match in _PROVIDER_CALL_RE.finditer(text):
        kind = match.group("kind")
        kv_map: dict[str, str] = {}
        for kv in _KV_STR_RE.finditer(match.group("body")):
            kv_map.setdefault(kv.group("k"), kv.group("v"))
        prov = kv_map.get("provider")
        if not prov:
            continue
        if kind == "uniCloud.init":
            name = prov
            ident = kv_map.get("spaceId") or kv_map.get("clientId") or kv_map.get("appid") or prov
        else:
            name = kind
            ident = prov
        location = f"{path}@{match.start()}"
        if len(name) > MAX_ID_LEN or len(ident) > MAX_ID_LEN:
            _append_gap(
                gaps,
                location,
                "over_budget",
                f"provider identifier exceeds bound {MAX_ID_LEN}",
                coverage,
            )
            continue
        _add_provider(
            providers,
            coverage,
            {"provider": name, "identifier": ident, "location": location},
        )
        for kv_key, kv_val in kv_map.items():
            if kv_key.lower() not in _JS_EXTRA_PROVIDER_KEYS:
                continue
            extra_provider = f"{name}.{kv_key}"
            if len(extra_provider) > MAX_ID_LEN or len(kv_val) > MAX_ID_LEN:
                _append_gap(
                    gaps,
                    location,
                    "over_budget",
                    f"provider identifier exceeds bound {MAX_ID_LEN}",
                    coverage,
                )
                continue
            if not _is_safe_text(kv_val):
                _append_gap(
                    gaps,
                    location,
                    "unsafe_text",
                    "provider identifier has unsafe characters",
                    coverage,
                )
                continue
            _add_provider(
                providers,
                coverage,
                {"provider": extra_provider, "identifier": kv_val, "location": location},
            )
    return endpoints_added


def bounded_target_paths(paths: Iterable[object]) -> list[str]:
    """UniApp read targets in analyzer order (sorted, duplicates kept)."""
    return sorted(p for p in paths if isinstance(p, str) and _UNIAPP_TARGET_RE.fullmatch(p))


def bounded_read_cap(used: int, declared: object) -> int | None:
    """Cap for the next bounded read, or None when the analyzer skips it without reading."""
    if used >= MAX_TOTAL_BYTES:
        return None
    if isinstance(declared, bool) or not isinstance(declared, int) or declared < 0:
        return None
    if declared > MAX_FILE_BYTES or used + declared > MAX_TOTAL_BYTES:
        return None
    return min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - used)


def bounded_read_charge(declared: int, cap: int, raw: object, reason: str | None) -> int:
    """Total-budget charge of one attempted bounded read."""
    if reason == "actual_over_cap":
        return cap
    if isinstance(raw, bytes):
        return max(declared, len(raw))
    return declared


class UniAppAnalyzer(BaseAnalyzer):
    """Offline bounded analyzer for UniApp/DCloud Android & iOS payloads."""

    name = "uniapp"
    requires: list[str] = []
    supported_platforms: frozenset[str] = frozenset({"android", "ios"})
    meta_key_categories = {
        "dex_strings_truncated": "coverage",
        "uniapp_appids": "record",
        "uniapp_providers": "record",
        "uniapp_gaps": "coverage",
        "uniapp_coverage": "coverage",
        "uniapp_list_failed": "coverage",
        "uniapp_files_truncated": "coverage",
        "uniapp_read_failed": "coverage",
        "uniapp_content_truncated": "coverage",
        "uniapp_oversize_skipped": "coverage",
        "uniapp_budget_exhausted": "coverage",
        "uniapp_items_truncated": "coverage",
    }
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        gaps: list[dict[str, str]] = []
        appids: list[dict[str, str]] = []
        providers: list[dict[str, str]] = []
        coverage: dict[str, int] = {
            "files_matched": 0,
            "files_attempted": 0,
            "files_examined": 0,
            "files_truncated": 0,
            "read_failed": 0,
            "oversize_skipped": 0,
            "content_truncated": 0,
            "budget_exhausted": 0,
            "bytes_read": 0,
            "endpoints_extracted": 0,
            "items_omitted": 0,
            "gaps_count": 0,
            "gaps_omitted": 0,
        }

        raw_platform = getattr(ctx, "platform", None)
        platform = raw_platform.strip().lower() if isinstance(raw_platform, str) else ""
        if platform not in {"android", "ios"}:
            result.meta["uniapp_appids"] = []
            result.meta["uniapp_providers"] = []
            result.meta["uniapp_gaps"] = []
            result.meta["uniapp_coverage"] = coverage
            return result

        list_failed = False
        try:
            all_paths = sorted(p for p in ctx.list_files() if isinstance(p, str))
        except Exception:  # noqa: BLE001
            _append_gap(gaps, "", "read_failed", "list_files failed", coverage)
            list_failed = True
            all_paths = []

        dir_re = _IOS_UNIAPP_DIR_RE if platform == "ios" else _UNIAPP_DIR_RE
        target_re = _IOS_UNIAPP_TARGET_RE if platform == "ios" else _UNIAPP_TARGET_RE
        seen_dir_appids: set[str] = set()
        target_paths: list[tuple[str, str]] = []
        for path in all_paths:
            dir_match = dir_re.match(path)
            if dir_match:
                appid = dir_match.group(1)
                dir_prefix = dir_match.group(0).rstrip("/") + "/"
                if appid not in seen_dir_appids:
                    seen_dir_appids.add(appid)
                    if len(appid) > MAX_ID_LEN:
                        _append_gap(
                            gaps,
                            dir_prefix,
                            "over_budget",
                            f"path appid length {len(appid)} exceeds bound {MAX_ID_LEN}",
                            coverage,
                        )
                    elif len(appids) < MAX_APPIDS:
                        appids.append(
                            {
                                "appid": appid,
                                "source": "path",
                                "location": truncate(dir_prefix, MAX_LOCATION_LEN),
                            }
                        )
                    else:
                        coverage["items_omitted"] += 1
            target_match = target_re.fullmatch(path)
            if target_match:
                target_paths.append((path, target_match.group(2)))

        coverage["files_matched"] = len(target_paths)
        duplicate_targets = {p for p, n in Counter(p for p, _ in target_paths).items() if n > 1}
        collector = EndpointCollector()
        bytes_budget_used = 0

        for path, filename in target_paths:
            if coverage["files_attempted"] >= MAX_FILES:
                coverage["files_truncated"] += 1
                _append_gap(
                    gaps,
                    path,
                    "truncated",
                    f"file count bound ({MAX_FILES}) exceeded",
                    coverage,
                )
                continue

            if bytes_budget_used >= MAX_TOTAL_BYTES:
                coverage["budget_exhausted"] = 1
                _append_gap(
                    gaps,
                    path,
                    "over_budget",
                    f"total byte bound ({MAX_TOTAL_BYTES}) exceeded",
                    coverage,
                )
                continue

            if not isinstance(ctx, BoundedReadContext):
                coverage["read_failed"] += 1
                _append_gap(gaps, path, "read_failed", "bounded read capability unavailable", coverage)
                continue

            try:
                declared = ctx.original_declared_size(path)
            except Exception:  # noqa: BLE001
                declared = None

            if isinstance(declared, bool) or not isinstance(declared, int) or declared < 0:
                coverage["read_failed"] += 1
                _append_gap(
                    gaps,
                    path,
                    "over_budget",
                    "missing or invalid declared size",
                    coverage,
                )
                continue

            if declared > MAX_FILE_BYTES:
                coverage["oversize_skipped"] += 1
                _append_gap(
                    gaps,
                    path,
                    "over_budget",
                    f"declared size {declared} exceeds per-file bound {MAX_FILE_BYTES}",
                    coverage,
                )
                continue
            if (bytes_budget_used + declared) > MAX_TOTAL_BYTES:
                coverage["budget_exhausted"] = 1
                _append_gap(
                    gaps,
                    path,
                    "over_budget",
                    f"total byte bound ({MAX_TOTAL_BYTES}) exceeded",
                    coverage,
                )
                continue

            cap = min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - bytes_budget_used)
            coverage["files_attempted"] += 1
            try:
                raw, reason = ctx.read_file_bounded(path, cap)
            except Exception:  # noqa: BLE001
                bytes_budget_used += bounded_read_charge(declared, cap, None, None)
                coverage["read_failed"] += 1
                _append_gap(gaps, path, "read_failed", "read_file raised", coverage)
                continue

            if reason == "actual_over_cap":
                # Decode stopped at cap+1 bytes: the declaration under-reported the member.
                bytes_budget_used += bounded_read_charge(declared, cap, raw, reason)
                if cap >= MAX_FILE_BYTES:
                    coverage["oversize_skipped"] += 1
                    _append_gap(
                        gaps,
                        path,
                        "over_budget",
                        f"actual size exceeds per-file bound {MAX_FILE_BYTES}",
                        coverage,
                    )
                else:
                    coverage["budget_exhausted"] = 1
                    _append_gap(
                        gaps,
                        path,
                        "over_budget",
                        f"total byte bound ({MAX_TOTAL_BYTES}) exceeded",
                        coverage,
                    )
                continue

            if not isinstance(raw, bytes):
                bytes_budget_used += bounded_read_charge(declared, cap, raw, reason)
                coverage["read_failed"] += 1
                if reason in FILE_READ_FAILURE_REASONS or reason in (
                    "missing_declaration", "declared_over_cap",
                ):
                    detail = f"bounded read failed ({reason})"
                else:
                    detail = "read_file returned non-bytes"
                _append_gap(gaps, path, "read_failed", detail, coverage)
                continue

            actual_len = len(raw)
            over_file = actual_len > MAX_FILE_BYTES
            over_total = (bytes_budget_used + actual_len) > MAX_TOTAL_BYTES
            bytes_budget_used += bounded_read_charge(declared, cap, raw, reason)

            if over_file:
                coverage["oversize_skipped"] += 1
                _append_gap(
                    gaps,
                    path,
                    "over_budget",
                    f"actual size {actual_len} exceeds per-file bound {MAX_FILE_BYTES}",
                    coverage,
                )
                continue
            if over_total:
                coverage["budget_exhausted"] = 1
                _append_gap(
                    gaps,
                    path,
                    "over_budget",
                    f"total byte bound ({MAX_TOTAL_BYTES}) exceeded",
                    coverage,
                )
                continue

            coverage["files_examined"] += 1
            coverage["bytes_read"] += actual_len
            provenance = {
                "extractor": _EXTRACTOR,
                "member_path": path,
                "member_sha256": hashlib.sha256(raw).hexdigest(),
            }
            locator_enabled = path not in duplicate_targets

            if filename == "manifest.json":
                coverage["endpoints_extracted"] += _scan_manifest(
                    path, raw, collector, appids, providers, gaps, coverage, provenance, locator_enabled
                )
            else:
                coverage["endpoints_extracted"] += _scan_static_text(
                    path, raw, collector, providers, gaps, coverage, provenance, locator_enabled
                )

        # uni-app x（UTS 编译至 Kotlin/DEX）：只读内存 DEX 字符串，绝不额外打开任何 ZIP 成员。
        classic_appids = {a["appid"] for a in appids}
        has_classic_www = bool(target_paths or seen_dir_appids)
        self._scan_uniappx_dex(
            ctx,
            result,
            collector,
            appids,
            providers,
            coverage,
            classic_appids=classic_appids,
            has_classic_www=has_classic_www,
        )

        # Deduplicate appids and providers deterministically while preserving provenance.
        unique_appids = list({(a["appid"], a["source"], a["location"]): a for a in appids}.values())
        unique_providers = list(
            {(p["provider"], p["identifier"], p["location"]): p for p in providers}.values()
        )
        coverage["gaps_count"] = len(gaps)

        result.endpoints = collector.endpoints({"url": 0, "domain": 1, "ip": 2})
        result.meta["uniapp_appids"] = unique_appids
        result.meta["uniapp_providers"] = unique_providers
        result.meta["uniapp_gaps"] = gaps
        result.meta["uniapp_coverage"] = coverage
        # Producer-local projection onto core/coverage.py suffixes; absent key = no event.
        if list_failed:
            result.meta["uniapp_list_failed"] = True
        if coverage["files_truncated"]:
            result.meta["uniapp_files_truncated"] = coverage["files_truncated"]
        if coverage["read_failed"]:
            result.meta["uniapp_read_failed"] = coverage["read_failed"]
        if coverage["content_truncated"]:
            result.meta["uniapp_content_truncated"] = coverage["content_truncated"]
        if coverage["oversize_skipped"]:
            result.meta["uniapp_oversize_skipped"] = coverage["oversize_skipped"]
        if coverage["budget_exhausted"]:
            result.meta["uniapp_budget_exhausted"] = True
        items_truncated = coverage["items_omitted"] + coverage["gaps_omitted"]
        if items_truncated:
            result.meta["uniapp_items_truncated"] = items_truncated
        return result

    def _scan_uniappx_dex(
        self,
        ctx: "AnalysisContext",
        result: AnalyzerResult,
        collector: EndpointCollector,
        appids: list[dict[str, str]],
        providers: list[dict[str, str]],
        coverage: dict[str, int],
        *,
        classic_appids: set[str],
        has_classic_www: bool,
    ) -> None:
        """检测 uni-app x (UTS/Kotlin DEX) 标记并仅从 DEX 字符串提取 AppID/uniCloud/UTS/业务 URL。"""
        raw_plat = getattr(ctx, "platform", "android")
        if (raw_plat.strip().lower() if isinstance(raw_plat, str) else "android") not in {"", "android"}:
            return
        if not (
            callable(getattr(ctx, "dex_string_records", None))
            or callable(getattr(ctx, "dex_strings", None))
        ):
            return
        records: list[tuple[int, DexStringRecord]] = []
        has_marker = False
        try:
            for idx, record in enumerate(iter_dex_records(ctx)):
                if idx >= _MAX_DEX_STRINGS:
                    logging.getLogger(__name__).warning(
                        "[%s] DEX 字符串超过上限 %d，截断扫描", self.name, _MAX_DEX_STRINGS
                    )
                    result.meta["dex_strings_truncated"] = True
                    break
                if not record.value:
                    continue
                if not has_marker and _UNIAPPX_DEX_MARKER_RE.search(record.value):
                    has_marker = True
                records.append((idx, record))
        except Exception:
            logging.getLogger(__name__).exception("[%s] 遍历 dex_strings 失败", self.name)
            return
        if not records or not has_marker:
            return

        seen_dex_appids: set[str] = set()
        seen_uts_modules: set[str] = set()
        seen_spaces: set[str] = set()
        seen_cloud_hosts: set[str] = set()
        seen_dex_urls: dict[str, int] = {}
        seen_dropped_urls: set[str] = set()
        seen_noise_urls: set[str] = set()
        seen_raw_dropped_urls: set[str] = set()
        seen_raw_noise_urls: set[str] = set()
        raw_alias_map: dict[str, str] = {}
        url_cache_cap = _MAX_DEX_URLS * 4
        url_alias_cap = _MAX_DEX_URLS * 2
        dup_url_occurrences = 0
        url_inspections = 0
        raw_url_segments = 0
        url_budget_hit = False
        discovery_rules: DiscoveryRules | None = None

        for idx, record in records:
            s = record.value
            loc = f"dex-string[{idx}]"
            rec_prov = dict(record.provenance) if record.provenance else {}
            rec_loc = dict(record.locator) if record.locator else None

            if "__UNI__" in s:
                for m in _UNIAPPX_APPID_RE.finditer(s):
                    appid = m.group(1)
                    if appid in seen_dex_appids or len(appid) > MAX_ID_LEN:
                        continue
                    seen_dex_appids.add(appid)
                    if len(appids) < MAX_APPIDS:
                        appids.append({"appid": appid, "source": "dex", "location": loc})
                        if not has_classic_www and appid not in classic_appids:
                            result.leads.append(
                                Lead(
                                    category=LeadCategory.CONFIG_KEY,
                                    value=f"DCLOUD_APPID={appid}",
                                    subject=_DCLOUD_RECIPIENT,
                                    where_to_request=_DCLOUD_RECIPIENT,
                                    evidence_to_obtain=list(_DCLOUD_EVIDENCE),
                                    confidence=Confidence.HIGH,
                                    source_refs=[
                                        Evidence(
                                            source="dex",
                                            location=loc,
                                            snippet=truncate(s, 160),
                                            provenance=dict(rec_prov),
                                            locator=dict(rec_loc or {}),
                                        )
                                    ],
                                    notes="uni-app x（UTS/Kotlin 编译态 DEX）静态提取的 DCloud AppID。",
                                    advice=ADVICE_INVESTIGATE,
                                )
                            )
                    else:
                        coverage["items_omitted"] += 1

            if "mp-" in s:
                for m in _UNICLOUD_SPACE_RE.finditer(s):
                    space_id = m.group(1)
                    if space_id in seen_spaces or len(space_id) > MAX_ID_LEN:
                        continue
                    seen_spaces.add(space_id)
                    _add_provider(
                        providers,
                        coverage,
                        {"provider": "uniCloud", "identifier": space_id, "location": loc},
                    )

            if "uts/sdk/modules/" in s or "uts.sdk.modules." in s:
                for m in _UTS_MODULE_RE.finditer(s):
                    mod = m.group(1)
                    if mod in seen_uts_modules or len(mod) > MAX_ID_LEN:
                        continue
                    seen_uts_modules.add(mod)
                    _add_provider(
                        providers,
                        coverage,
                        {"provider": "uts.sdk.modules", "identifier": mod, "location": loc},
                    )

            if "://" in s:
                if url_budget_hit:
                    coverage["items_omitted"] += 1
                    continue
                for seg_start, t_end in _iter_dex_url_segments(s):
                    if raw_url_segments >= _MAX_DEX_URL_RAW_SCAN:
                        url_budget_hit = True
                        coverage["budget_exhausted"] = 1
                        coverage["items_omitted"] += 1
                        break
                    raw_url_segments += 1
                    if t_end - seg_start > _MAX_DEX_URL_LEN:
                        if url_inspections >= _MAX_DEX_URL_INSPECTIONS:
                            url_budget_hit = True
                            coverage["budget_exhausted"] = 1
                            coverage["items_omitted"] += 1
                            break
                        url_inspections += 1
                        coverage["items_omitted"] += 1
                        continue
                    cleaned = strip_url_tail(s[seg_start:t_end])
                    if not cleaned:
                        continue
                    target_url = raw_alias_map.get(cleaned, cleaned)
                    if target_url in seen_dex_urls:
                        if (
                            seen_dex_urls[target_url] >= _MAX_DEX_URL_OCCURRENCES
                            or dup_url_occurrences >= _MAX_DEX_URL_DUP_OCCURRENCES
                        ):
                            coverage["items_omitted"] += 1
                            continue
                        seen_dex_urls[target_url] += 1
                        dup_url_occurrences += 1
                        url_prov = dict(rec_prov)
                        url_prov.setdefault("extractor", "uniappx-dex-v1")
                        url_prov["dex_index"] = str(idx)
                        _record_url(collector, target_url, loc, url_prov, rec_loc)
                        continue
                    if (
                        cleaned in seen_dropped_urls
                        or cleaned in seen_raw_dropped_urls
                        or target_url in seen_dropped_urls
                        or cleaned in seen_noise_urls
                        or cleaned in seen_raw_noise_urls
                    ):
                        continue
                    if url_inspections >= _MAX_DEX_URL_INSPECTIONS:
                        url_budget_hit = True
                        coverage["budget_exhausted"] = 1
                        coverage["items_omitted"] += 1
                        break
                    url_inspections += 1
                    if infra.is_xml_namespace_url(cleaned):
                        if len(seen_noise_urls) < url_cache_cap:
                            seen_noise_urls.add(cleaned)
                        continue
                    parsed = _sanitize_url(cleaned)
                    if parsed is None:
                        if len(seen_noise_urls) < url_cache_cap:
                            seen_noise_urls.add(cleaned)
                        continue
                    sanitized_url, _scheme, host = parsed
                    if sanitized_url in seen_dex_urls:
                        if sanitized_url != cleaned and len(raw_alias_map) < url_alias_cap:
                            raw_alias_map[cleaned] = sanitized_url
                        if (
                            seen_dex_urls[sanitized_url] >= _MAX_DEX_URL_OCCURRENCES
                            or dup_url_occurrences >= _MAX_DEX_URL_DUP_OCCURRENCES
                        ):
                            coverage["items_omitted"] += 1
                            continue
                        seen_dex_urls[sanitized_url] += 1
                        dup_url_occurrences += 1
                        url_prov = dict(rec_prov)
                        url_prov.setdefault("extractor", "uniappx-dex-v1")
                        url_prov["dex_index"] = str(idx)
                        _record_url(collector, sanitized_url, loc, url_prov, rec_loc)
                        continue
                    if sanitized_url in seen_dropped_urls:
                        if cleaned != sanitized_url and len(seen_raw_dropped_urls) < url_cache_cap:
                            seen_raw_dropped_urls.add(cleaned)
                        continue
                    if sanitized_url in seen_noise_urls:
                        if cleaned != sanitized_url and len(seen_raw_noise_urls) < url_cache_cap:
                            seen_raw_noise_urls.add(cleaned)
                        continue
                    is_unicloud_ep = _is_unicloud_host(host)
                    if not is_unicloud_ep:
                        if host == "localhost":
                            if len(seen_noise_urls) < url_cache_cap:
                                seen_noise_urls.add(sanitized_url)
                            if cleaned != sanitized_url and len(seen_raw_noise_urls) < url_cache_cap:
                                seen_raw_noise_urls.add(cleaned)
                            continue
                        if infra.is_known_infra(host):
                            is_tenant = (
                                infra.tenant_bucket(host) is not None
                                or infra.tenant_distribution(host) is not None
                            )
                            if not is_tenant:
                                if discovery_rules is None:
                                    discovery_rules = DiscoveryRules.load()
                                if classify_dead_drop_url(sanitized_url, discovery_rules) is None:
                                    if len(seen_noise_urls) < url_cache_cap:
                                        seen_noise_urls.add(sanitized_url)
                                    if cleaned != sanitized_url and len(seen_raw_noise_urls) < url_cache_cap:
                                        seen_raw_noise_urls.add(cleaned)
                                    continue
                    if len(seen_dex_urls) >= _MAX_DEX_URLS:
                        if len(seen_dropped_urls) < url_cache_cap:
                            seen_dropped_urls.add(sanitized_url)
                        if cleaned != sanitized_url and len(seen_raw_dropped_urls) < url_cache_cap:
                            seen_raw_dropped_urls.add(cleaned)
                        coverage["items_omitted"] += 1
                        continue
                    seen_dex_urls[sanitized_url] = 1
                    if sanitized_url != cleaned and len(raw_alias_map) < url_alias_cap:
                        raw_alias_map[cleaned] = sanitized_url
                    url_prov = dict(rec_prov)
                    url_prov.setdefault("extractor", "uniappx-dex-v1")
                    url_prov["dex_index"] = str(idx)
                    if is_unicloud_ep and host not in seen_cloud_hosts and len(host) <= MAX_ID_LEN:
                        seen_cloud_hosts.add(host)
                        _add_provider(
                            providers,
                            coverage,
                            {"provider": "uniCloud.endpoint", "identifier": host, "location": loc},
                        )
                    added = _record_url(collector, sanitized_url, loc, url_prov, rec_loc)
                    if added:
                        coverage["endpoints_extracted"] += added

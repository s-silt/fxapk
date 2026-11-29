"""Offline bounded UniApp / DCloud APK static analyzer.

Inspects only ``assets/apps/__UNI__*/www/`` structure and its static config/service
artifacts (``manifest.json``, ``app-service.js``, ``__uniappservice.html``) under
separate file-count, per-file-byte, and total-byte budgets.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from fxapk.analyzers._common import EndpointCollector
from fxapk.core.json_contract import reject_nonfinite_json_constant
from fxapk.core.models import AnalyzerResult, Evidence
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
_UNIAPP_TARGET_RE = re.compile(
    r"^assets/apps/(__UNI__[A-Za-z0-9_-]+)/www/(manifest\.json|app-service\.js|__uniappservice\.html)$"
)
_UNIAPP_DIR_RE = re.compile(r"^assets/apps/(__UNI__[A-Za-z0-9_-]+)/www(?:/|$)")
_APPID_RE = re.compile(r"^__UNI__[A-Za-z0-9_-]+$")

_URL_LITERAL_RE = re.compile(
    r"""(?P<q>['"])(?P<url>(?:https?|wss?)://[^\s'"`<>\\]{4,2048})(?P=q)"""
)
_PROVIDER_CALL_RE = re.compile(
    r"""(?P<kind>uniCloud\.init|provider)\s*[:(]\s*(?:\{[^}]{0,512}\}|['"](?P<val>[A-Za-z0-9_.-]{2,64})['"])""",
    re.DOTALL,
)
_KV_STR_RE = re.compile(
    r"""['"]?(?P<k>provider|spaceId|clientId|appid|appId|channel)['"]?\s*:\s*['"](?P<v>[A-Za-z0-9_.-]{2,128})['"]"""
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
    {"provider", "appid", "appId", "spaceId", "clientId", "channel", "merchantId", "projectId"}
)
_SECRET_KEY_PARTS = ("secret", "token", "password", "passwd", "private", "apikey", "appkey", "key")


def _is_secret_key(key: str) -> bool:
    low = key.lower()
    return any(part in low for part in _SECRET_KEY_PARTS)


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


def _sanitize_url_path(path: str) -> str:
    if not path:
        return ""
    segments = path.split("/")
    sanitized: list[str] = []
    redact_next = False
    for seg in segments:
        if not seg:
            sanitized.append(seg)
            continue
        low = seg.lower()
        if redact_next:
            sanitized.append("<redacted>")
            redact_next = False
            continue
        if "=" in seg and any(part in low for part in _SECRET_KEY_PARTS):
            sanitized.append("<redacted>")
            continue
        if any(part in low for part in _SECRET_KEY_PARTS):
            sanitized.append(seg)
            redact_next = True
            continue
        sanitized.append(seg)
    return "/".join(sanitized)


def _sanitize_url(raw_url: str) -> tuple[str, str, str] | None:
    url = strip_url_tail(raw_url.strip())
    if not url or len(url) > MAX_LITERAL_LEN:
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
    except ValueError:
        return None
    if not host or not valid_url_host(host):
        return None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    clean_path = _sanitize_url_path(parsed.path)
    sanitized = f"{scheme}://{netloc}{clean_path}"
    return sanitized, scheme, host


def _record_url(
    collector: EndpointCollector,
    raw_url: str,
    location: str,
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
    )
    collector.add(sanitized_url, "url", ev, is_cleartext=is_clear, is_private=is_priv)
    kind = "ip" if parse_ipv4(host) is not None else "domain"
    collector.add(host, kind, ev, is_cleartext=is_clear, is_private=is_priv)
    return 1


def _scan_manifest(
    path: str,
    raw: bytes,
    collector: EndpointCollector,
    appids: list[dict[str, str]],
    providers: list[dict[str, str]],
    gaps: list[dict[str, str]],
    coverage: dict[str, int] | None = None,
) -> int:
    if _looks_encrypted_or_binary(raw):
        _append_gap(gaps, path, "encrypted", "non-utf8 or binary manifest.json")
        return 0
    try:
        tree = json.loads(raw.decode("utf-8"), parse_constant=reject_nonfinite_json_constant)
    except (ValueError, UnicodeError, RecursionError):
        _append_gap(gaps, path, "truncated", "invalid or truncated manifest.json")
        return 0
    if not isinstance(tree, dict):
        _append_gap(gaps, path, "truncated", "manifest.json root is not an object")
        return 0

    raw_id = tree.get("id")
    if isinstance(raw_id, str):
        cleaned_id = raw_id.strip()
        if _APPID_RE.match(cleaned_id):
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
                        "location": truncate(f"{path}#/id", MAX_LOCATION_LEN),
                    }
                )

    if tree.get("encrypt") or tree.get("encrypted"):
        _append_gap(gaps, path, "encrypted", "manifest declares encryption")
    endpoints_added = 0
    pending: list[tuple[str, Any, str]] = [("", tree, "")]
    visited = 0
    while pending:
        if visited >= MAX_JSON_NODES:
            _append_gap(gaps, path, "over_budget", "json node limit reached")
            break
        pointer, value, provider_ctx = pending.pop()
        visited += 1
        if isinstance(value, dict):
            for key, item in reversed(list(value.items())):
                if not isinstance(key, str):
                    continue
                token = key.replace("~", "~0").replace("/", "~1")
                next_ptr = f"{pointer}/{token}"
                next_provider = provider_ctx
                if key in _PROVIDER_SECTIONS:
                    next_provider = key
                elif provider_ctx in _PROVIDER_SECTIONS and isinstance(item, dict):
                    next_provider = f"{provider_ctx}.{key}"
                if (
                    next_provider
                    and key in _SAFE_ID_KEYS
                    and not _is_secret_key(key)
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
                    elif len(providers) < MAX_PROVIDERS:
                        providers.append(
                            {
                                "provider": next_provider,
                                "identifier": ident,
                                "location": truncate(f"{path}#{next_ptr}", MAX_LOCATION_LEN),
                            }
                        )
                if _is_secret_key(key) and isinstance(item, str):
                    continue
                pending.append((next_ptr, item, next_provider))
        elif isinstance(value, list):
            for idx in reversed(range(len(value))):
                pending.append((f"{pointer}/{idx}", value[idx], provider_ctx))
        elif isinstance(value, str) and any(
            s in value for s in ("http://", "https://", "ws://", "wss://")
        ):
            endpoints_added += _record_url(
                collector,
                value,
                f"{path}#{pointer}",
            )
    return endpoints_added


def _scan_static_text(
    path: str,
    raw: bytes,
    collector: EndpointCollector,
    providers: list[dict[str, str]],
    gaps: list[dict[str, str]],
    coverage: dict[str, int] | None = None,
) -> int:
    if _looks_encrypted_or_binary(raw):
        _append_gap(gaps, path, "encrypted", "non-utf8 or binary payload")
        return 0
    text = raw.decode("utf-8")
    endpoints_added = 0
    for match in _URL_LITERAL_RE.finditer(text):
        url = match.group("url")
        endpoints_added += _record_url(
            collector,
            url,
            f"{path}@{match.start()}",
        )
    for match in _PROVIDER_CALL_RE.finditer(text):
        if len(providers) >= MAX_PROVIDERS:
            break
        val = match.group("val")
        if val:
            if len(val) > MAX_ID_LEN:
                _append_gap(
                    gaps,
                    f"{path}@{match.start()}",
                    "over_budget",
                    f"provider identifier exceeds bound {MAX_ID_LEN}",
                    coverage,
                )
                continue
            providers.append(
                {
                    "provider": "static_provider",
                    "identifier": val,
                    "location": truncate(f"{path}@{match.start()}", MAX_LOCATION_LEN),
                }
            )
            continue
        block = match.group(0)
        kv_map = {m.group("k"): m.group("v") for m in _KV_STR_RE.finditer(block)}
        prov = kv_map.get("provider")
        if prov:
            ident = kv_map.get("spaceId") or kv_map.get("clientId") or kv_map.get("appid") or prov
            if len(prov) > MAX_ID_LEN or len(ident) > MAX_ID_LEN:
                _append_gap(
                    gaps,
                    f"{path}@{match.start()}",
                    "over_budget",
                    f"provider identifier exceeds bound {MAX_ID_LEN}",
                    coverage,
                )
                continue
            providers.append(
                {
                    "provider": prov,
                    "identifier": ident,
                    "location": truncate(f"{path}@{match.start()}", MAX_LOCATION_LEN),
                }
            )
    return endpoints_added


class UniAppAnalyzer(BaseAnalyzer):
    """Offline bounded analyzer for UniApp/DCloud APK payloads."""

    name = "uniapp"
    requires = ["apk"]
    meta_key_categories = {
        "uniapp_detected": "signal",
        "uniapp_appids": "record",
        "uniapp_providers": "record",
        "uniapp_gaps": "coverage",
        "uniapp_coverage": "coverage",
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
            "bytes_read": 0,
            "endpoints_extracted": 0,
            "gaps_count": 0,
            "gaps_omitted": 0,
        }

        raw_platform = getattr(ctx, "platform", None)
        platform = raw_platform.strip().lower() if isinstance(raw_platform, str) else ""
        if platform != "android":
            result.meta["uniapp_detected"] = False
            result.meta["uniapp_appids"] = []
            result.meta["uniapp_providers"] = []
            result.meta["uniapp_gaps"] = []
            result.meta["uniapp_coverage"] = coverage
            return result

        try:
            all_paths = sorted(p for p in ctx.list_files() if isinstance(p, str))
        except Exception:  # noqa: BLE001
            _append_gap(gaps, "", "read_failed", "list_files failed", coverage)
            all_paths = []

        seen_dir_appids: set[str] = set()
        target_paths: list[tuple[str, str]] = []
        for path in all_paths:
            dir_match = _UNIAPP_DIR_RE.match(path)
            if dir_match:
                appid = dir_match.group(1)
                if appid not in seen_dir_appids:
                    seen_dir_appids.add(appid)
                    if len(appid) > MAX_ID_LEN:
                        _append_gap(
                            gaps,
                            f"assets/apps/{appid}/www/",
                            "over_budget",
                            f"path appid length {len(appid)} exceeds bound {MAX_ID_LEN}",
                            coverage,
                        )
                    elif len(appids) < MAX_APPIDS:
                        appids.append(
                            {
                                "appid": appid,
                                "source": "path",
                                "location": truncate(f"assets/apps/{appid}/www/", MAX_LOCATION_LEN),
                            }
                        )
            target_match = _UNIAPP_TARGET_RE.match(path)
            if target_match:
                target_paths.append((path, target_match.group(2)))

        coverage["files_matched"] = len(target_paths)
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
                _append_gap(
                    gaps,
                    path,
                    "over_budget",
                    f"total byte bound ({MAX_TOTAL_BYTES}) exceeded",
                    coverage,
                )
                continue

            try:
                declared = ctx.declared_size(path)
            except Exception:  # noqa: BLE001
                declared = None

            if isinstance(declared, bool) or not isinstance(declared, int) or declared < 0:
                _append_gap(
                    gaps,
                    path,
                    "over_budget",
                    "missing or invalid declared size",
                    coverage,
                )
                continue

            if declared > MAX_FILE_BYTES:
                _append_gap(
                    gaps,
                    path,
                    "over_budget",
                    f"declared size {declared} exceeds per-file bound {MAX_FILE_BYTES}",
                    coverage,
                )
                continue
            if (bytes_budget_used + declared) > MAX_TOTAL_BYTES:
                _append_gap(
                    gaps,
                    path,
                    "over_budget",
                    f"total byte bound ({MAX_TOTAL_BYTES}) exceeded",
                    coverage,
                )
                continue

            coverage["files_attempted"] += 1
            try:
                raw = ctx.read_file(path)
            except Exception:  # noqa: BLE001
                bytes_budget_used += declared
                _append_gap(gaps, path, "read_failed", "read_file raised", coverage)
                continue

            if not isinstance(raw, bytes):
                bytes_budget_used += declared
                _append_gap(gaps, path, "read_failed", "read_file returned non-bytes", coverage)
                continue

            actual_len = len(raw)
            over_file = actual_len > MAX_FILE_BYTES
            over_total = (bytes_budget_used + actual_len) > MAX_TOTAL_BYTES
            bytes_budget_used += max(declared, actual_len)

            if over_file:
                _append_gap(
                    gaps,
                    path,
                    "over_budget",
                    f"actual size {actual_len} exceeds per-file bound {MAX_FILE_BYTES}",
                    coverage,
                )
                continue
            if over_total:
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

            if filename == "manifest.json":
                coverage["endpoints_extracted"] += _scan_manifest(
                    path, raw, collector, appids, providers, gaps, coverage
                )
            else:
                coverage["endpoints_extracted"] += _scan_static_text(
                    path, raw, collector, providers, gaps, coverage
                )

        # Deduplicate appids and providers deterministically while preserving provenance.
        unique_appids = list({(a["appid"], a["source"], a["location"]): a for a in appids}.values())[
            :MAX_APPIDS
        ]
        unique_providers = list(
            {(p["provider"], p["identifier"], p["location"]): p for p in providers}.values()
        )[:MAX_PROVIDERS]
        coverage["gaps_count"] = len(gaps)

        result.endpoints = collector.endpoints({"url": 0, "domain": 1, "ip": 2})
        result.meta["uniapp_detected"] = bool(unique_appids or target_paths)
        result.meta["uniapp_appids"] = unique_appids
        result.meta["uniapp_providers"] = unique_providers
        result.meta["uniapp_gaps"] = gaps
        result.meta["uniapp_coverage"] = coverage
        return result

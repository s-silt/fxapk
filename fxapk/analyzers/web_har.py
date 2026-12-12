"""Offline HAR request/response evidence, with explicit omissions and bounds."""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import ipaddress
import logging
from collections.abc import Mapping
from datetime import datetime
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlsplit

from fxapk.analyzers._common import EndpointCollector
from fxapk.analyzers.endpoints import EndpointsAnalyzer
from fxapk.analyzers.web_evidence import MAX_FILES, coverage_meta_categories_for
from fxapk.core.json_contract import parse_finite_json_float, reject_nonfinite_json_constant
from fxapk.core.json_io import loads_bounded
from fxapk.core.models import AnalyzerResult, Evidence
from fxapk.core.registry import BaseAnalyzer
from fxapk.core.webctx import (
    WebBodyInput, WebContext, _explicit_gb_charset, canonical_evidence_name,
    looks_binary, normalize_text_bytes,
)

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

MAX_ENTRIES = 1000
MAX_BODY_BYTES = 1024 * 1024
MAX_TOTAL_BODY_BYTES = 4 * 1024 * 1024
#: HAR inputs totalling at least this many bytes are decoded in the owned, bounded child.
ISOLATION_MIN_INPUT_BYTES = 16 * 1024 * 1024

logger = logging.getLogger(__name__)
_MIME_WS_TRANS = str.maketrans("", "", "\r\n \t")
_BINARY_MIME_PREFIXES: tuple[str, ...] = ("image/", "video/", "audio/", "font/")
_BINARY_MIMES: frozenset[str] = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/x-zip-compressed",
        "application/gzip",
        "application/x-gzip",
        "application/wasm",
        "application/vnd.android.package-archive",
    }
)
_MIME_VIRTUAL_SUFFIX: dict[str, str] = {
    "text/html": ".html",
    "application/xhtml+xml": ".html",
    "application/javascript": ".js",
    "text/javascript": ".js",
    "application/ecmascript": ".js",
    "text/ecmascript": ".js",
    "application/x-javascript": ".js",
    "application/json": ".json",
    "text/json": ".json",
}


def _is_binary_mime(mime: str) -> bool:
    if not mime or mime == "image/svg+xml":
        return False
    return mime.startswith(_BINARY_MIME_PREFIXES) or mime in _BINARY_MIMES


def _response_content_types(
    response: Mapping[str, object], content: Mapping[str, object]
) -> tuple[str, str]:
    """Return ``(mime_base, content_type_for_charset)`` from content.mimeType and response headers."""
    raw_mime = content.get("mimeType")
    mime_full = raw_mime.strip() if isinstance(raw_mime, str) else ""
    header_ct = ""
    headers = response.get("headers")
    if isinstance(headers, list):
        for item in headers[:256]:
            if not isinstance(item, Mapping):
                continue
            name = item.get("name")
            val = item.get("value")
            if isinstance(name, str) and name.strip().lower() == "content-type" and isinstance(val, str):
                header_ct = val.strip()
                break
    elif isinstance(headers, Mapping):
        for name, val in headers.items():
            if isinstance(name, str) and name.strip().lower() == "content-type" and isinstance(val, str):
                header_ct = val.strip()
                break
    mime_base = (mime_full or header_ct).split(";", 1)[0].strip().lower()
    ct_for_charset = header_ct if (header_ct and "charset" in header_ct.lower()) else (mime_full or header_ct)
    return mime_base, ct_for_charset


def _http_url(value: object, base: str = "") -> str | None:
    if not isinstance(value, str) or len(value) > 8192 or any(ord(ch) < 32 for ch in value):
        return None
    try:
        value = urljoin(base, value) if base else value
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        _ = parsed.port
        return value
    except ValueError:
        return None


def _timestamp(value: object) -> float | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return date.timestamp() if date.tzinfo is not None else None
    except (ValueError, OverflowError, OSError):
        return None


class WebHarAnalyzer(BaseAnalyzer):
    name = "web_har"
    requires = ["web"]
    meta_key_categories = {"web_har_records": "record", "web_har_summary": "coverage",
                           "web_har_items_truncated": "coverage", "web_har_isolation": "coverage",
                           **coverage_meta_categories_for(name)}
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result, bodies = _decode_for_analysis(ctx)
        result.evidence_inputs = {body.location: body.provenance() for body in bodies}
        if bodies:
            body_result = EndpointsAnalyzer().analyze(WebContext(
                ctx.config, files={body.location: body.data for body in bodies},
            ))
            if body_result.error:
                result.meta["web_har_summary"]["gaps"]["body_analysis_failed"] = 1
            for endpoint in body_result.endpoints:
                for evidence in endpoint.evidences:
                    evidence.source = "web"
            result.endpoints = body_result.endpoints + result.endpoints
        return result


_HAR_SUFFIXES = (".har", ".har.json")


def _har_inputs(ctx: "AnalysisContext", budget: int) -> tuple[dict[str, bytes], int, int, bool] | None:
    """Exactly ``_iter_text``'s selection: sorted, suffix, stop after ``MAX_FILES`` read inputs.

    Returns ``(files, read_failed, total, files_truncated)``; ``files_truncated`` follows the
    baseline rule (any path left once ``MAX_FILES`` are read). Stops reading once ``budget``
    is passed; the caller then degrades on ``input_limit``. ``None`` when listing fails,
    leaving that explicit gap to the raw decoder.
    """
    try:
        paths = sorted(p for p in ctx.list_files() if isinstance(p, str))
    except Exception:  # noqa: BLE001 - the raw decoder records list_failed
        return None
    files: dict[str, bytes] = {}
    failed = total = 0
    truncated = False
    for path in paths:
        if len(files) >= MAX_FILES:
            truncated = True
            break
        if total > budget:
            break
        if not path.lower().endswith(_HAR_SUFFIXES):
            continue
        try:
            data = ctx.read_file(path)
        except Exception:  # noqa: BLE001 - counted like _iter_text
            failed += 1
            continue
        if not isinstance(data, (bytes, bytearray)):
            failed += data is not None
            continue
        files[path] = bytes(data)  # no copy for ``bytes``
        total += len(data)
    return files, failed, total, truncated


def _web_ctx_is_small(ctx: "AnalysisContext") -> bool:
    """``WebContext`` holds exact bytes, so declared sizes decide without reading or copying.

    Upper bound over every suffix match; selection may only read fewer bytes.
    """
    if not isinstance(ctx, WebContext):
        return False
    try:
        total = 0
        for path in ctx.list_files():
            if isinstance(path, str) and path.lower().endswith(_HAR_SUFFIXES):
                size = ctx.declared_size(path)
                if size is None:
                    return False
                total += size
                if total >= ISOLATION_MIN_INPUT_BYTES:
                    return False
    except Exception:  # noqa: BLE001 - undecided; the gathering path records it
        return False
    return True


def _apply_selection_gaps(result: AnalyzerResult, failed: int, truncated: bool) -> None:
    # Literal HAR-only keys: the static meta contract attributes each write to web_har alone.
    if failed:
        result.meta["web_har_read_failed"] = int(result.meta.get("web_har_read_failed", 0)) + failed
    if truncated:
        result.meta["web_har_files_truncated"] = True


def _restore_child_meta(result: AnalyzerResult, meta: dict[str, object]) -> None:
    """Copy the child's ``_decode_har_raw`` meta field by field; these are all keys it can write."""
    if "web_har_list_failed" in meta:
        result.meta["web_har_list_failed"] = meta["web_har_list_failed"]
    if "web_har_files_truncated" in meta:
        result.meta["web_har_files_truncated"] = meta["web_har_files_truncated"]
    if "web_har_read_failed" in meta:
        result.meta["web_har_read_failed"] = meta["web_har_read_failed"]
    if "web_har_content_truncated" in meta:
        result.meta["web_har_content_truncated"] = meta["web_har_content_truncated"]
    if "web_har_items_truncated" in meta:
        result.meta["web_har_items_truncated"] = meta["web_har_items_truncated"]
    if "web_har_records" in meta:
        result.meta["web_har_records"] = meta["web_har_records"]
    if "web_har_summary" in meta:
        result.meta["web_har_summary"] = meta["web_har_summary"]


def _decode_for_analysis(ctx: "AnalysisContext") -> tuple[AnalyzerResult, tuple[WebBodyInput, ...]]:
    """Large offline HAR inputs go to the owned child; small ones use the raw decoder.

    An unverified child run (macOS without memory limits, undrained output, resource hits)
    yields an explicit failed result and no bodies. There is no in-process fallback.
    """
    if type(ctx) is not WebContext:
        return _decode_for_analysis_uncached(ctx)

    cache_key = (
        MAX_ENTRIES,
        MAX_BODY_BYTES,
        MAX_TOTAL_BODY_BYTES,
        ISOLATION_MIN_INPUT_BYTES,
        MAX_FILES,
    )
    # Hold lock across miss->decode->store to prevent thundering-herd duplicate subprocesses.
    with ctx._har_decode_lock:
        cached = ctx._har_decode_cache.get(cache_key)
        if cached is None:
            result, bodies = _decode_for_analysis_uncached(ctx)
            cached = (
                copy.deepcopy(result.meta),
                copy.deepcopy(result.endpoints),
                result.error,
                bodies,
            )
            ctx._har_decode_cache[cache_key] = cached
            return result, bodies

    cached_meta, cached_endpoints, cached_error, cached_bodies = cached
    restored = AnalyzerResult(
        analyzer="web_har",
        endpoints=copy.deepcopy(cached_endpoints),
        error=cached_error,
    )
    copied_meta = copy.deepcopy(cached_meta)
    _restore_child_meta(restored, copied_meta)
    if "web_har_isolation" in copied_meta:
        restored.meta["web_har_isolation"] = copied_meta["web_har_isolation"]
    return restored, cached_bodies


def _decode_for_analysis_uncached(
    ctx: "AnalysisContext",
) -> tuple[AnalyzerResult, tuple[WebBodyInput, ...]]:
    from fxapk.core.isolated_ingest import IngestLimits, run_isolated

    if _web_ctx_is_small(ctx):
        return _decode_har_raw(ctx)
    limits = IngestLimits()
    gathered = _har_inputs(ctx, limits.max_input_bytes)
    if gathered is None:
        return _decode_har_raw(ctx)
    files, failed, total, truncated = gathered
    if total < ISOLATION_MIN_INPUT_BYTES:
        # Decode the already-read bytes; no second read of the source context.
        result, bodies = _decode_har_raw(WebContext(ctx.config, files=files))
        _apply_selection_gaps(result, failed, truncated)
        return result, bodies
    outcome = run_isolated("har", files, limits)
    if outcome.value is None:
        reason = str(outcome.receipt.get("reason"))
        result = AnalyzerResult(analyzer="web_har", error=f"isolation_failed: {reason}")
        result.meta["web_har_records"] = []
        result.meta["web_har_summary"] = {
            "examined_entries": 0, "processed_entries": 0, "decoded_body_bytes": 0,
            "gaps": {"isolation_failed": 1}, "complete_export_verified": False,
            "network_requests": 0, "target_app_attribution_verified": False,
        }
        # Every selected input is unread from the consumer's view: never implies coverage.
        _apply_selection_gaps(result, len(files) + failed, truncated)
        result.meta["web_har_isolation"] = outcome.receipt
        return result, ()
    value = outcome.value
    result = AnalyzerResult(analyzer="web_har", endpoints=list(value.endpoints), error=value.error)
    _restore_child_meta(result, dict(value.meta))
    _apply_selection_gaps(result, failed, truncated)
    result.meta["web_har_isolation"] = outcome.receipt
    return result, value.bodies


def decode_har_evidence(ctx: "AnalysisContext") -> tuple[AnalyzerResult, tuple[WebBodyInput, ...]]:
    """Decode bounded HAR exports for independent static consumers.

    Same bounded choice as ``WebHarAnalyzer``: large inputs only decode in the owned child.
    No context mutation or analyzer-order dependency.
    """
    return _decode_for_analysis(ctx)


def _decode_har_raw(ctx: "AnalysisContext") -> tuple[AnalyzerResult, tuple[WebBodyInput, ...]]:
    """In-process decoder; only for the isolated worker and inputs below the isolation threshold.

    The result carries HAR records/coverage; virtual bodies carry their exact entry and source hashes.
    """
    from fxapk.core.isolated_ingest import IngestLimits

    result = AnalyzerResult(analyzer="web_har")
    collector = EndpointCollector()
    records: list[dict[str, object]] = []
    bodies: list[WebBodyInput] = []
    gaps: dict[str, int] = {}
    total_body = 0
    examined = 0
    max_har_input_bytes = IngestLimits().max_input_bytes

    def gap(code: str) -> None:
        gaps[code] = gaps.get(code, 0) + 1

    try:
        raw_paths = [p for p in ctx.list_files() if isinstance(p, str)]
    except Exception:
        logger.exception("[web_har] 列举 HAR 证据文件失败")
        result.meta["web_har_list_failed"] = True
        raw_paths = []

    har_files_read = 0
    io_read_failed = 0
    total_har_input_bytes = 0
    for path in sorted(raw_paths):
        if not path.lower().endswith(_HAR_SUFFIXES):
            continue
        if har_files_read >= MAX_FILES:
            result.meta["web_har_files_truncated"] = True
            break
        try:
            data = ctx.read_file(path)
        except Exception:
            logger.exception("[web_har] 读取 HAR 证据失败：%s", path)
            io_read_failed += 1
            continue
        if not isinstance(data, (bytes, bytearray)):
            if data is not None:
                io_read_failed += 1
            continue
        raw_har = bytes(data)
        if total_har_input_bytes + len(raw_har) > max_har_input_bytes:
            gap("har_input_budget_exceeded")
            break
        total_har_input_bytes += len(raw_har)
        har_files_read += 1
        source_sha256 = hashlib.sha256(raw_har).hexdigest()
        try:
            text = raw_har.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            gap("invalid_har_json")
            continue
        try:
            payload = loads_bounded(
                text.lstrip("\ufeff"), parse_constant=reject_nonfinite_json_constant,
                parse_float=parse_finite_json_float,
            )
        except (ValueError, RecursionError):
            gap("invalid_har_json")
            continue
        log = payload.get("log") if isinstance(payload, dict) else None
        entries = log.get("entries") if isinstance(log, dict) else None
        if not isinstance(entries, list):
            gap("missing_entries")
            continue
        for index, entry in enumerate(entries):
            if examined >= MAX_ENTRIES:
                gap("entry_budget_exceeded")
                break
            examined += 1
            if not isinstance(entry, Mapping):
                gap("invalid_entry")
                continue
            request, response = entry.get("request"), entry.get("response")
            if not isinstance(request, Mapping) or not isinstance(response, Mapping):
                gap("missing_request_or_response")
                continue
            url = _http_url(request.get("url"))
            if not url:
                gap("invalid_request_url")
                continue
            location = f"{path}#/log/entries/{index}"
            observed = _timestamp(entry.get("startedDateTime"))
            evidence = Evidence(
                source="web", location=location + "/request/url", observed_at=observed,
                provenance={"extractor": "web-har-v1", "member_path": path,
                            "member_sha256": source_sha256},
                locator={"json_pointer": f"/log/entries/{index}/request/url"},
                structure_status="parsed",
            )
            collector.add(url, "url", evidence)
            host = urlsplit(url).hostname or ""
            try:
                ip = ipaddress.ip_address(host)
                kind, private = "ip", not ip.is_global
            except ValueError:
                kind, private = "domain", False
            collector.add(host, kind, evidence, is_private=private)
            status = response.get("status")
            status = status if isinstance(status, int) and not isinstance(status, bool) and 0 <= status <= 599 else None
            method = request.get("method")
            method = method.upper() if isinstance(method, str) and len(method) <= 32 and method.isascii() and method.isalpha() else "UNKNOWN"
            row: dict[str, object] = {
                "source_file": path, "source_sha256": source_sha256,
                "body_truncated": entry.get("_body_truncated") is True,
                "method": method, "entry_ref": location, "request_url": url, "status": status,
                "response_recorded": bool(status and status >= 100),
                "observed_at": observed, "target_app_attribution_verified": False,
                "body_state": "absent",
            }
            # An explicit redirect relationship, never inferred from adjacent requests.
            redirect = _http_url(response.get("redirectURL"), url)
            if redirect and status is not None and 300 <= status < 400:
                row["redirect_url"] = redirect
                collector.add(redirect, "url", Evidence(
                    source="web", location=location + "/response/redirectURL", observed_at=observed,
                    provenance=dict(evidence.provenance),
                    locator={"json_pointer": f"/log/entries/{index}/response/redirectURL"},
                    structure_status="parsed",
                ))
            server_ip = entry.get("serverIPAddress")
            if isinstance(server_ip, str):
                try:
                    row["server_ip"] = str(ipaddress.ip_address(server_ip))
                except ValueError:
                    gap("invalid_server_ip")
            content = response.get("content")
            content = content if isinstance(content, Mapping) else {}
            mime, content_type = _response_content_types(response, content)
            body = content.get("text")
            if isinstance(body, str):
                if len(body) > MAX_BODY_BYTES * 2:
                    row["body_state"] = "over_limit"
                    gap("body_budget_exceeded")
                else:
                    try:
                        encoding = content.get("encoding")
                        if encoding not in (None, "", "base64"):
                            raise ValueError("unsupported_body_encoding")
                        if encoding == "base64":
                            raw = base64.b64decode(body.translate(_MIME_WS_TRANS), validate=True)
                        else:
                            raw = body.encode("utf-8")
                        if len(raw) > MAX_BODY_BYTES:
                            row["body_state"] = "over_limit"
                            gap("body_budget_exceeded")
                        elif _is_binary_mime(mime) or looks_binary(raw):
                            row["body_state"] = "captured"
                            row["body_sha256"] = hashlib.sha256(raw).hexdigest()
                        else:
                            declared_gb = _explicit_gb_charset(raw, content_type) if encoding == "base64" else None
                            plain, decode_error = normalize_text_bytes(raw, declared_charset=declared_gb)
                            if decode_error is None and looks_binary(plain):
                                row["body_state"] = "captured"
                                row["body_sha256"] = hashlib.sha256(raw).hexdigest()
                            elif total_body + len(raw) > MAX_TOTAL_BODY_BYTES:
                                row["body_state"] = "over_limit"
                                gap("body_budget_exceeded")
                            else:
                                total_body += len(raw)
                                row["body_state"] = "captured"
                                raw_sha256 = hashlib.sha256(raw).hexdigest()
                                row["body_sha256"] = raw_sha256
                                if decode_error is not None:
                                    gap("body_text_decode_error")
                                elif entry.get("_body_content_encoding") in (None, "", "identity"):
                                    virtual = canonical_evidence_name(location + "/response/content.body", plain)
                                    if virtual.endswith(".txt") and mime in _MIME_VIRTUAL_SUFFIX:
                                        virtual = virtual[:-4] + _MIME_VIRTUAL_SUFFIX[mime]
                                    row["body_location"] = virtual
                                    row["body_text_sha256"] = hashlib.sha256(plain).hexdigest()
                                    bodies.append(WebBodyInput(
                                        location=virtual, data=plain, source_file=path,
                                        source_sha256=source_sha256, entry_ref=location,
                                        body_sha256=raw_sha256,
                                        body_truncated=entry.get("_body_truncated") is True,
                                    ))
                    except (ValueError, UnicodeError, binascii.Error):
                        row["body_state"] = "decode_error"
                        gap("body_decode_error")
            else:
                gap("body_not_exported")
            if observed is None:
                gap("observation_time_missing")
            if not row["response_recorded"]:
                gap("response_not_recorded")
            if entry.get("_body_content_encoding") not in (None, "", "identity"):
                gap("content_encoding_not_decoded")
                if row["body_state"] == "captured":
                    row["body_state"] = "captured_encoded"
            if entry.get("_body_truncated") is True:
                gap("exported_body_truncated")
                if row["body_state"] == "captured":
                    row["body_state"] = "captured_truncated"
            records.append(row)
    result.endpoints.extend(collector.endpoints({"url": 0, "domain": 1, "ip": 2}))
    failed = io_read_failed + gaps.get("invalid_har_json", 0) + gaps.get("missing_entries", 0)
    if failed:
        result.meta["web_har_read_failed"] = int(result.meta.get("web_har_read_failed", 0)) + failed
    if gaps.get("entry_budget_exceeded") or gaps.get("body_budget_exceeded"):
        result.meta["web_har_items_truncated"] = gaps.get("entry_budget_exceeded", 0) + gaps.get("body_budget_exceeded", 0)
    content_truncated = gaps.get("exported_body_truncated", 0) + gaps.get("har_input_budget_exceeded", 0)
    if content_truncated:
        result.meta["web_har_content_truncated"] = content_truncated
    result.meta["web_har_records"] = records
    result.meta["web_har_summary"] = {
        "examined_entries": examined, "processed_entries": len(records), "decoded_body_bytes": total_body,
        "gaps": dict(sorted(gaps.items())), "complete_export_verified": False,
        "network_requests": 0, "target_app_attribution_verified": False,
    }
    return result, tuple(bodies)

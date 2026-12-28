"""Bounded comparison of an explicit CDN resource and an evidence-derived candidate.

No address discovery, bucket guessing, or automatic redirects; multi-signal
independent-endpoint corroboration can confirm an origin candidate.
Cloud VM attribution is deliberately separate from HTTP resource association.
"""
from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
import hashlib
import http.client
import ipaddress
import json
import logging
import re
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from fxapk.core.atomic import atomic_create_bytes
from fxapk.core.case_identity import normalize_case_id
from fxapk.core.pinned_transport import PinnedConnection as _PinnedConnection

logger = logging.getLogger(__name__)

MAX_BYTES = 2 * 1024 * 1024
TIMEOUT = 15
_SAFE_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")

_CHAR_HEADER_EXACT = frozenset({"etag", "last-modified", "content-type", "server"})
_OBJSTORE_HEADER_PREFIXES = ("x-oss-", "x-amz-", "x-cos-", "x-bce-")
_OBJSTORE_PER_REQ_HEADERS = frozenset({
    "x-oss-request-id", "x-amz-request-id", "x-amz-id-2",
    "x-cos-request-id", "x-bce-request-id", "x-bce-debug-id",
})
SHARED_CDN_PLATFORM_ORG_TOKENS: tuple[str, ...] = (
    "cloudflare", "cloudfront", "amazon", "akamai", "fastly",
    "aliyun", "alibaba", "阿里云", "阿里巴巴",
    "tencent", "qcloud", "腾讯",
    "huawei", "华为",
    "baidu", "百度",
    "wangsu", "chinanetcenter", "网宿",
    "imperva", "incapsula",
    "vercel", "netlify", "github", "firebase",
)
_SHARED_CERT_SAN_BRAND_LABELS: frozenset[str] = frozenset({
    "cloudflare", "cloudfront", "akamai", "akamaized", "akamaitechnologies",
    "fastly", "aliyuncs", "alicdn", "myqcloud", "huaweicloud", "bcebos",
    "imperva", "incapsula", "vercel", "netlify", "github", "firebaseapp",
})
_ASCII_WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")

# Only documented public endpoint shapes. Custom domains remain unclassified.
# A pattern match identifies an address convention, not ownership or liveness.
_STORAGE = (
    ("aliyun_oss", r"(?:(?P<bucket>[a-z0-9][a-z0-9-]*)\.)?(?P<endpoint>oss-[a-z0-9-]+\.aliyuncs\.com)",
     "https://help.aliyun.com/zh/oss/user-guide/regions-and-endpoints"),  # leak-scan: allow 存储地址模式的公开厂商文档来源，非目标地址：help.aliyun.com
    ("tencent_cos", r"(?:(?P<bucket>[a-z0-9-]+-[0-9]+)\.)?(?P<endpoint>cos\.[a-z0-9-]+\.myqcloud\.com)",
     "https://cloud.tencent.com/document/product/436/6224"),  # leak-scan: allow 存储地址模式的公开厂商文档来源，非目标地址：cloud.tencent.com
    ("huawei_obs", r"(?:(?P<bucket>[a-z0-9][a-z0-9-]*)\.)?(?P<endpoint>obs\.[a-z0-9-]+\.myhuaweicloud\.com)",
     "https://support.huaweicloud.com/obs_faq/obs_faq_0031.html"),  # leak-scan: allow 存储地址模式的公开厂商文档来源，非目标地址：support.huaweicloud.com
    ("volcengine_tos", r"(?:(?P<bucket>[a-z0-9][a-z0-9-]*)\.)?(?P<endpoint>tos-(?:s3-)?[a-z0-9-]+\.volces\.com)",
     "https://www.volcengine.com/docs/6561/107356"),  # leak-scan: allow 存储地址模式的公开厂商文档来源，非目标地址：www.volcengine.com
    ("baidu_bos", r"(?:(?P<bucket>[a-z0-9][a-z0-9-]*)\.)?(?P<endpoint>(?:bj|gz|su)\.bcebos\.com)",
     "https://cloud.baidu.com/doc/BOS/s/ckaqihkra-en"),  # leak-scan: allow 存储地址模式的公开厂商文档来源，非目标地址：cloud.baidu.com
    ("kingsoft_ks3", r"(?:(?P<bucket>[a-z0-9][a-z0-9-]*)\.)?(?P<endpoint>ks3-[a-z0-9-]+\.ksyuncs\.com)",
     "https://docs.ksyun.com/documents/6761"),  # leak-scan: allow 存储地址模式的公开厂商文档来源，非目标地址：docs.ksyun.com
)


def storage_address(host: str) -> dict[str, Any] | None:
    host = host.lower().rstrip(".")
    for product, pattern, source in _STORAGE:
        match = re.fullmatch(pattern, host)
        if match and "internal" not in match["endpoint"]:
            bucket = match["bucket"]
            return {"product": product, "bucket": bucket, "endpoint": match["endpoint"],
                    "scope": "bucket_address" if bucket else "regional_endpoint_only",
                    "basis": "documented_domain_pattern", "source": source}
    return None


def _url(value: str) -> dict[str, Any]:
    if not value or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise ValueError("URL must not contain whitespace or control characters")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("An absolute HTTP(S) URL is required")
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise ValueError("URL credentials and fragments are not supported")
    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    if not re.fullmatch(r"[a-z0-9.:-]+", host) or "%" in host:
        raise ValueError("Invalid URL host")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    path = parsed.path or "/"
    target = path + ("?" + parsed.query if parsed.query else "")
    try:
        target.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("URL path must be percent-encoded") from exc
    authority = f"[{host}]" if ":" in host else host
    if port != (443 if parsed.scheme == "https" else 80):
        authority += f":{port}"
    return {"url": value, "scheme": parsed.scheme, "host": host, "port": port,
            "host_header": authority, "sni": host if parsed.scheme == "https" else None,
            "request_target": target, "storage": storage_address(host)}


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _token_matches_org(org: str, token: str) -> bool:
    lowered = org.strip().lower()
    tok = token.strip().lower()
    if not lowered or not tok:
        return False
    if any(ch not in _ASCII_WORD_CHARS and not ch.isspace() and ch not in ".-_" for ch in tok):
        return tok in lowered
    start = 0
    while True:
        idx = lowered.find(tok, start)
        if idx < 0:
            return False
        before_ok = idx == 0 or lowered[idx - 1] not in _ASCII_WORD_CHARS
        end = idx + len(tok)
        after_ok = end >= len(lowered) or lowered[end] not in _ASCII_WORD_CHARS
        if before_ok and after_ok:
            return True
        start = idx + 1


def is_shared_cdn_or_platform_org(org: str | None) -> bool:
    if not isinstance(org, str) or not org.strip():
        return False
    return any(_token_matches_org(org, tok) for tok in SHARED_CDN_PLATFORM_ORG_TOKENS)


def san_matches_host(host: str, sans: Sequence[str]) -> bool:
    norm_host = host.strip().lower().rstrip(".")
    if not norm_host or _is_ip_literal(norm_host):
        return False
    for raw in sans:
        san = str(raw or "").strip().lower().rstrip(".")
        if not san:
            continue
        if norm_host == san:
            return True
        if san.startswith("*.") and norm_host.endswith(san[1:]) and norm_host.count(".") == san.count("."):
            return True
    return False


def is_shared_cdn_or_platform_cert(
    *,
    subject_org: str | None = None,
    sans: Sequence[str] = (),
    edge_provider_observation: Mapping[str, Any] | None = None,
) -> bool:
    if is_shared_cdn_or_platform_org(subject_org):
        return True
    for raw in sans:
        san = str(raw or "").strip().lower().rstrip(".")
        labels = [lbl for lbl in san.lstrip("*.").split(".") if lbl]
        if len(labels) >= 2 and labels[-2] in _SHARED_CERT_SAN_BRAND_LABELS:
            return True
    if isinstance(edge_provider_observation, Mapping) and edge_provider_observation.get("name"):
        if edge_provider_observation.get("tier") in {"confirmed", "probable"}:
            return True
    return False


def parse_leaf_certificate_der(der_bytes: bytes) -> dict[str, Any]:
    """Parse X.509 leaf DER bytes into digest, JA4X, subject, issuer, SANs, and policy OIDs."""
    from fxapk.network.fingerprints import ja4x_cert

    info: dict[str, Any] = {
        "certificate_sha256": hashlib.sha256(der_bytes).hexdigest(),
        "certificate_der_base64": base64.b64encode(der_bytes).decode("ascii"),
    }
    ja4x_val = ja4x_cert(der_bytes)
    if ja4x_val is not None:
        info["ja4x"] = ja4x_val
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        cert = x509.load_der_x509_certificate(der_bytes)
    except Exception as exc:  # noqa: BLE001 - synthetic DER stub or unparseable DER
        logger.debug("[origin-check] leaf DER X.509 parse skipped: %s", type(exc).__name__)
        return info

    def _name_fields(name: Any) -> dict[str, str]:
        out: dict[str, str] = {}
        for oid, field in (
            (NameOID.COMMON_NAME, "common_name"),
            (NameOID.ORGANIZATION_NAME, "organization"),
            (NameOID.LOCALITY_NAME, "locality"),
            (NameOID.STATE_OR_PROVINCE_NAME, "state"),
            (NameOID.COUNTRY_NAME, "country"),
        ):
            attrs = name.get_attributes_for_oid(oid)
            if attrs:
                text = str(attrs[0].value).strip()
                if text:
                    out[field] = text
        return out

    subject = _name_fields(cert.subject)
    issuer = _name_fields(cert.issuer)
    if subject:
        info["certificate_subject"] = subject
    if issuer:
        info["certificate_issuer"] = issuer
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        info["certificate_san"] = sorted({
            str(dns).strip().lower().rstrip(".")
            for dns in san_ext.value.get_values_for_type(x509.DNSName)
            if str(dns).strip()
        })
    except x509.ExtensionNotFound:
        info["certificate_san"] = []
    try:
        pol_ext = cert.extensions.get_extension_for_class(x509.CertificatePolicies)
        info["certificate_policy_oids"] = sorted({
            str(policy.policy_identifier.dotted_string)
            for policy in pol_ext.value
        })
    except x509.ExtensionNotFound:
        info["certificate_policy_oids"] = []
    return info


def _normalize_headers(raw_headers: Any) -> dict[str, str]:
    header_map: dict[str, str] = {}
    if isinstance(raw_headers, Mapping):
        items = list(raw_headers.items())
    elif isinstance(raw_headers, list):
        items = [pair for pair in raw_headers if isinstance(pair, (list, tuple)) and len(pair) == 2]
    else:
        return header_map
    for key, value in items:
        k = str(key).strip().lower()
        v = str(value).strip()
        if not k:
            continue
        header_map[k] = f"{header_map[k]}, {v}" if k in header_map else v
    return header_map


def _iter_header_pairs(raw_headers: Any) -> list[tuple[str, str]]:
    if isinstance(raw_headers, Mapping):
        items = list(raw_headers.items())
    elif isinstance(raw_headers, (list, tuple)):
        items = [pair for pair in raw_headers if isinstance(pair, (list, tuple)) and len(pair) == 2]
    else:
        return []
    return [(str(key).strip().lower(), str(value)) for key, value in items if str(key).strip()]


def parse_content_length_headers(raw_headers: Any) -> tuple[int | None, bool]:
    """Parse Content-Length header(s) safely; accept identical duplicates, reject conflicts or non-digits."""
    values = [value for key, value in _iter_header_pairs(raw_headers) if key == "content-length"]
    if not values:
        return None, True
    parsed: set[int] = set()
    for raw_val in values:
        if not raw_val.strip():
            return None, False
        for part in raw_val.split(","):
            tok = part.strip()
            if not tok or not tok.isascii() or not tok.isdigit():
                return None, False
            significant = tok.lstrip("0") or "0"
            if len(significant) > 32:
                return None, False
            parsed.add(int(significant))
    if len(parsed) != 1:
        return None, False
    return next(iter(parsed)), True


def is_identity_content_encoding(raw_headers: Any) -> bool:
    """Return True iff Content-Encoding is absent, empty, or strictly identity."""
    values = [value for key, value in _iter_header_pairs(raw_headers) if key == "content-encoding"]
    for raw_val in values:
        text = raw_val.strip()
        if not text:
            continue
        tokens = [part.strip().lower() for part in text.split(",")]
        if any(tok != "identity" for tok in tokens):
            return False
    return True


def _characteristic_headers(header_map: Mapping[str, str]) -> dict[str, str]:
    return {
        key: value
        for key, value in sorted(header_map.items())
        if value and (key in _CHAR_HEADER_EXACT or key.startswith(_OBJSTORE_HEADER_PREFIXES))
    }


ERROR_PAGE_SKELETON_MAX_BYTES = 256 * 1024
_SKELETON_DYNAMIC_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|[0-9a-f]{16,}"
    r"|[a-z0-9+/_=-]{24,}"
    r"|\d+"
)
_GENERIC_ERROR_PAGE_MARKERS = (
    "<center>nginx", "<center>openresty", "<center>tengine", "<address>apache", "apache tomcat",
    "whitelabel error page", "microsoft-iis", "iis windows server", "litespeed web server", "thinkphp",
    "not found on this server",
)
_GENERIC_ERROR_PAGE_MIN_CHARS = 96


def error_page_skeleton(body: bytes, request: Mapping[str, Any]) -> tuple[str, bool] | None:
    """Skeleton digest of an error page and whether it looks like a stock default page."""
    if not body or len(body) > ERROR_PAGE_SKELETON_MAX_BYTES:
        return None
    text = body.decode("utf-8", errors="replace").lower()
    target = str(request.get("request_target") or "")
    host_header = str(request.get("host_header") or "")
    echoes = {target, target.split("?", 1)[0], host_header, host_header.rsplit(":", 1)[0],
              str(request.get("host") or ""), str(request.get("connect_ip") or "")}
    for echo in sorted((e.lower() for e in echoes if len(e) >= 2), key=len, reverse=True):
        text = text.replace(echo, " \x00t ")
    text = " ".join(_SKELETON_DYNAMIC_RE.sub(" \x00d ", text).split())
    if not text:
        return None
    generic = len(text) < _GENERIC_ERROR_PAGE_MIN_CHARS or any(marker in text for marker in _GENERIC_ERROR_PAGE_MARKERS)
    return hashlib.sha256(text.encode("utf-8")).hexdigest(), generic


def _error_page_corroboration(reference: Mapping[str, Any], candidate: Mapping[str, Any]) -> dict[str, Any] | None:
    rows = (reference, candidate)
    if not all(row.get("status") == "observed" and row.get("body_complete") is True for row in rows):
        return None
    status = reference.get("http_status")
    if type(status) is not int or status != candidate.get("http_status") or not 400 <= status <= 599:
        return None
    digests = [row.get("error_page_skeleton_sha256") for row in rows]
    if not all(isinstance(d, str) and re.fullmatch(r"[0-9a-f]{64}", d) for d in digests):
        return None
    ref_ip = reference.get("connected_ip") or reference.get("peer_ip")
    cand_ip = candidate.get("connected_ip") or candidate.get("peer_ip")
    if not ref_ip or not cand_ip or ref_ip == cand_ip or _candidate_edge_observation(candidate) is not None:
        return None
    match = digests[0] == digests[1]
    generic = any(row.get("error_page_generic") is not False for row in rows)
    reason = ("error_page_skeleton_differs" if not match
              else "error_page_skeleton_match_generic_page" if generic
              else "error_page_skeleton_match")
    return {"http_status": status, "skeleton_match": match, "generic_default_page": generic,
            "corroboration_only": True, "reason": reason}


def build_plan(reference_url: str, candidate_url: str, *, case_id: str,
               source_note: str, candidate_ip: str = "") -> dict[str, Any]:
    """Pure offline plan. URL authority controls Host/SNI even with a pinned IP.

    For direct-IP HTTPS candidates against a domain reference, SNI/Host default to
    the declared reference business hostname so TLS validation remains enabled.
    """
    if not case_id.strip() or not source_note.strip():
        raise ValueError("case_id and candidate source note are required")
    case_id = normalize_case_id(case_id)
    reference, candidate = _url(reference_url), _url(candidate_url)
    if candidate_ip:
        candidate["connect_ip"] = str(ipaddress.ip_address(candidate_ip))
    if (
        candidate["scheme"] == "https"
        and _is_ip_literal(candidate["host"])
        and not _is_ip_literal(reference["host"])
    ):
        candidate.setdefault("connect_ip", candidate["host"])
        candidate["sni"] = reference["host"]
        candidate["host_header"] = (
            reference["host"]
            if candidate["port"] == 443
            else f"{reference['host']}:{candidate['port']}"
        )
    if reference == candidate:
        raise ValueError("Reference and candidate are identical; no independent comparison")
    return {"schema": "fxapk-origin-check-1", "case_id": case_id, "source_note": source_note,
            "reference": reference, "candidate": candidate, "max_requests": 2,
            "max_body_bytes_per_request": MAX_BYTES, "timeout_seconds": TIMEOUT,
            "follow_redirects": False, "method": "GET", "status": "planned",
            "origin_status": "not_confirmed", "scope": "specified_resource_only"}


def _public_ip(value: str) -> str:
    # Keep the shared network policy, but do not load HTTP clients for CLI registration.
    from fxapk.config.fetch import _ip_is_blocked

    address = ipaddress.ip_address(value)
    # ★与 config.fetch._ip_is_blocked 同一判据（is_global 白名单 + NAT64/6to4/
    #   Teredo/IPv4-mapped 内嵌 IPv4 递归）——旧的 is_global+mapped 检查会放行
    #   64:ff9b::/96 包内网 IPv4 的 NAT64 地址（DNS rebinding 入口）。  # leak-scan: allow RFC 6052 NAT64 前缀，判据注释非主机地址
    if _ip_is_blocked(address):
        raise ValueError("Candidate/request address is not a public Internet address")
    return str(address)


def _resolve(request: dict[str, Any]) -> list[str]:
    if request.get("connect_ip"):
        return [_public_ip(request["connect_ip"])]
    # Resolve once, validate every answer and pin addresses; no hidden reconnect/DNS rebind.
    answers = socket.getaddrinfo(request["host"], request["port"], type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(_public_ip(str(row[4][0])) for row in answers))
    if not addresses:
        raise ValueError("No usable address")
    return addresses



def fetch_resource(
    request: dict[str, Any],
    directory: Path,
    label: str,
    *,
    reference_host: str | None = None,
) -> dict[str, Any]:
    """One GET, no inherited proxy/auth/cookies, TLS verification enabled, bounded body."""
    if not isinstance(label, str) or ".." in label or _SAFE_LABEL_RE.fullmatch(label) is None:
        raise ValueError("invalid_label")
    effective_request = dict(request)
    if (
        effective_request.get("scheme") == "https"
        and isinstance(effective_request.get("host"), str)
        and _is_ip_literal(effective_request["host"])
        and isinstance(reference_host, str)
        and reference_host.strip()
        and not _is_ip_literal(reference_host.strip())
    ):
        ref_domain = reference_host.strip().lower().rstrip(".")
        effective_request.setdefault("connect_ip", effective_request["host"])
        if not effective_request.get("sni") or _is_ip_literal(str(effective_request["sni"])):
            effective_request["sni"] = ref_domain
        if _is_ip_literal(str(effective_request.get("host_header", "")).split(":", 1)[0].strip("[]")):
            port = effective_request.get("port", 443)
            effective_request["host_header"] = ref_domain if port == 443 else f"{ref_domain}:{port}"

    result: dict[str, Any] = {"request": effective_request, "observed_at": datetime.now(timezone.utc).isoformat(),
                              "status": "failed", "body_complete": False, "connected_ip": None}
    connection = None
    try:
        addresses = _resolve(effective_request)
        connection = _PinnedConnection(effective_request, addresses)
        started = time.monotonic()
        connection.request("GET", effective_request["request_target"], headers={
            "Host": effective_request["host_header"], "Accept-Encoding": "identity", "Connection": "close",
            "User-Agent": "fxapk-origin-check/1"})
        peer_ip = getattr(connection, "peer_ip", None)
        result["connected_ip"] = peer_ip
        result["peer_ip"] = peer_ip
        sock = getattr(connection, "sock", None)
        getpeercert = getattr(sock, "getpeercert", None)
        if effective_request.get("scheme") == "https" and callable(getpeercert):
            try:
                der = getpeercert(binary_form=True)
            except TypeError:
                der = b""
            if isinstance(der, (bytes, bytearray)) and der:
                cert_info = parse_leaf_certificate_der(bytes(der))
                result.update(cert_info)
                result["tls_verified"] = True
                sel_alpn = getattr(sock, "selected_alpn_protocol", None)
                if callable(sel_alpn) and isinstance(alpn := sel_alpn(), str) and alpn:
                    result["alpn"] = alpn
                ver_fn = getattr(sock, "version", None)
                if callable(ver_fn) and isinstance(tls_ver := ver_fn(), str) and tls_ver:
                    result["tls_version"] = tls_ver
                if "certificate_san" not in result:
                    try:
                        peer_dict = getpeercert()
                    except TypeError:
                        peer_dict = None
                    if isinstance(peer_dict, Mapping):
                        raw_sans = peer_dict.get("subjectAltName", ())
                        if isinstance(raw_sans, (list, tuple)):
                            result["certificate_san"] = sorted({
                                str(val).strip().lower().rstrip(".")
                                for kind, val in raw_sans
                                if kind == "DNS" and isinstance(val, str) and val.strip()
                            })
        response = connection.getresponse()
        raw_headers = response.getheaders()
        result["http_status"] = response.status
        result["response_headers"] = raw_headers  # preserve duplicate fields
        header_map = _normalize_headers(raw_headers)
        char_headers = _characteristic_headers(header_map)
        if char_headers:
            result["characteristic_headers"] = char_headers
        from fxapk.core.attribution import score_edge_provider

        edge_obs = score_edge_provider({"response_headers": header_map})
        if edge_obs is not None:
            result["edge_provider_observation"] = edge_obs
        body = bytearray()
        try:
            while len(body) <= MAX_BYTES:
                if time.monotonic() - started >= TIMEOUT:
                    raise TimeoutError("Response time limit")
                chunk = response.read1(min(65536, MAX_BYTES + 1 - len(body)))
                if not chunk:
                    result["body_complete"] = True
                    break
                body.extend(chunk)
            if len(body) > MAX_BYTES:
                del body[MAX_BYTES:]
                result["body_complete"] = False
            raw_header_names = {key for key, _value in _iter_header_pairs(raw_headers)}
            declared_len, cl_valid = parse_content_length_headers(raw_headers)
            if declared_len is None and cl_valid and "content-length" not in raw_header_names:
                fallback_cl = response.getheader("Content-Length")
                if fallback_cl is not None:
                    declared_len, cl_valid = parse_content_length_headers([("content-length", fallback_cl)])
            if not cl_valid or (declared_len is not None and declared_len != len(body)):
                result["body_complete"] = False
            encoding_ok = is_identity_content_encoding(raw_headers)
            if encoding_ok and "content-encoding" not in raw_header_names:
                fallback_ce = response.getheader("Content-Encoding")
                if fallback_ce is not None and not is_identity_content_encoding([("content-encoding", fallback_ce)]):
                    encoding_ok = False
            result["representation_complete"] = bool(result["body_complete"] and encoding_ok)
            if not encoding_ok:
                result["body_complete"] = False
            result["status"] = "observed"
            status_code = result.get("http_status")
            if result["body_complete"] and type(status_code) is int and 400 <= status_code <= 599:
                skeleton = error_page_skeleton(bytes(body), effective_request)
                if skeleton is not None:
                    result["error_page_skeleton_sha256"], result["error_page_generic"] = skeleton
        finally:
            path = directory / f"{label}.body"
            if not atomic_create_bytes(path, bytes(body)):
                raise FileExistsError("artifact_exists")
            result.update(body_file=path.name, body_bytes=len(body),
                          body_sha256=hashlib.sha256(body).hexdigest())
    except FileExistsError:
        raise
    except (OSError, ValueError, http.client.HTTPException) as exc:
        result["error_type"] = type(exc).__name__  # no credential-bearing URL/error text in console
        result["status"] = "failed"
    finally:
        if connection:
            connection.close()
    return result


def _candidate_edge_observation(obs: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """Return a confirmed/probable CDN or edge observation from stored field or headers/ASN."""
    stored = obs.get("edge_provider_observation")
    if (
        isinstance(stored, Mapping)
        and stored.get("name")
        and stored.get("tier") in {"confirmed", "probable"}
    ):
        return stored
    header_map = {
        **_normalize_headers(obs.get("characteristic_headers")),
        **_normalize_headers(obs.get("response_headers")),
    }
    edge_signals: dict[str, Any] = {}
    if header_map:
        edge_signals["response_headers"] = header_map
    if obs.get("asn") is not None:
        edge_signals["asn"] = obs.get("asn")
    if isinstance(obs.get("cname_chain"), list) and obs["cname_chain"]:
        edge_signals["cname_chain"] = obs["cname_chain"]
    if not edge_signals:
        return None
    from fxapk.core.attribution import score_edge_provider

    scored = score_edge_provider(edge_signals)
    if (
        isinstance(scored, Mapping)
        and scored.get("name")
        and scored.get("tier") in {"confirmed", "probable"}
    ):
        return scored
    return None


def _verified_cert_fields(obs: Mapping[str, Any]) -> dict[str, Any] | None:
    """Validate optional DER base64 against certificate_sha256; return normalized cert metadata."""
    if obs.get("tls_verified") is not True:
        return None
    raw_b64 = obs.get("certificate_der_base64") or obs.get("der_base64")
    declared_sha = str(obs.get("certificate_sha256") or "").lower()
    if isinstance(raw_b64, str) and raw_b64.strip():
        try:
            der = base64.b64decode(raw_b64, validate=True)
        except (ValueError, TypeError):
            return None
        actual_sha = hashlib.sha256(der).hexdigest()
        if declared_sha and actual_sha != declared_sha:
            return None
        parsed = parse_leaf_certificate_der(der)
        if "certificate_subject" in parsed:
            return parsed
        return {
            "certificate_sha256": actual_sha,
            "certificate_subject": obs.get("certificate_subject") or {},
            "certificate_san": obs.get("certificate_san") or obs.get("san") or [],
            **({"ja4x": parsed["ja4x"]} if isinstance(parsed.get("ja4x"), str) and parsed["ja4x"] else {}),
        }
    return {
        "certificate_sha256": declared_sha,
        "certificate_subject": obs.get("certificate_subject") or {},
        "certificate_san": obs.get("certificate_san") or obs.get("san") or [],
        **({"ja4x": obs["ja4x"]} if isinstance(obs.get("ja4x"), str) and obs["ja4x"] else {}),
    }


_PEER_SNI_REFUSAL_KINDS = frozenset({
    "tls_alert", "tcp_rst", "eof", "cert_verification_failed", "ssl_error",
})


def _sni_differential_observed(
    candidate: Mapping[str, Any], cand_cert: Mapping[str, Any]
) -> bool:
    """True when verified non-shared target SNI differs from pseudo-random SNI on the same peer IP."""
    rand_obs = candidate.get("tls_random_sni")
    if not isinstance(rand_obs, Mapping):
        return False
    target_ip = candidate.get("connected_ip") or candidate.get("peer_ip")
    if not isinstance(target_ip, str) or not target_ip or rand_obs.get("peer_ip") != target_ip:
        return False
    refusal = rand_obs.get("refusal_shape")
    if isinstance(refusal, Mapping) and refusal.get("kind") in _PEER_SNI_REFUSAL_KINDS:
        return True
    cand_sha = str(cand_cert.get("certificate_sha256") or "").lower()
    rand_sha = str(rand_obs.get("certificate_sha256") or "").lower()
    if cand_sha and rand_sha and cand_sha != rand_sha:
        return True
    cand_ja4x = str(cand_cert.get("ja4x") or "")
    rand_ja4x = str(rand_obs.get("ja4x") or "")
    if cand_ja4x and rand_ja4x and cand_ja4x != rand_ja4x:
        return True
    cand_ja4s = str(candidate.get("ja4s") or "")
    rand_ja4s = str(rand_obs.get("ja4s") or "")
    return bool(cand_ja4s and rand_ja4s and cand_ja4s != rand_ja4s)


def _tls_stack_signals(
    reference: Mapping[str, Any],
    candidate: Mapping[str, Any],
    ref_cert: Mapping[str, Any] | None,
    cand_cert: Mapping[str, Any] | None,
) -> list[str]:
    """Auxiliary TLS/QUIC stack-consistency signals (never standalone origin confirmation)."""
    from fxapk.network.fingerprints import JA4S_CANONICAL_RE, JA4X_CANONICAL_RE

    signals: list[str] = []
    ref_ja4s = str(reference.get("ja4s") or "")
    cand_ja4s = str(candidate.get("ja4s") or "")
    if ref_ja4s and ref_ja4s == cand_ja4s and JA4S_CANONICAL_RE.fullmatch(cand_ja4s):
        signals.append("tls_ja4s_match")
    ref_ja4x = str((ref_cert or {}).get("ja4x") or "")
    cand_ja4x = str((cand_cert or {}).get("ja4x") or "")
    if ref_ja4x and ref_ja4x == cand_ja4x and JA4X_CANONICAL_RE.fullmatch(cand_ja4x):
        signals.append("tls_ja4x_match")
    ref_alpn = str(reference.get("alpn") or "").strip().lower()
    cand_alpn = str(candidate.get("alpn") or "").strip().lower()
    if ref_alpn and ref_alpn == cand_alpn:
        signals.append("tls_alpn_match")
    ref_quic = reference.get("quic")
    cand_quic = candidate.get("quic")
    if isinstance(ref_quic, Mapping) and isinstance(cand_quic, Mapping):
        rq_ja4s = str(ref_quic.get("ja4s") or "")
        cq_ja4s = str(cand_quic.get("ja4s") or "")
        if rq_ja4s and rq_ja4s == cq_ja4s and JA4S_CANONICAL_RE.fullmatch(cq_ja4s):
            signals.append("tls_quic_stack_consistent")
    return signals


def _cert_signals(reference: Mapping[str, Any], candidate: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    strong_signals: list[str] = []
    cand_cert = _verified_cert_fields(candidate)
    if cand_cert is None:
        return strong_signals, []
    cand_subj = cand_cert.get("certificate_subject")
    cand_org = (
        cand_subj.get("organization")
        or cand_subj.get("organizationName")
        or cand_subj.get("O")
        if isinstance(cand_subj, Mapping)
        else None
    )
    cand_sans = cand_cert.get("certificate_san") or ()
    cand_sans_list = [str(s) for s in cand_sans] if isinstance(cand_sans, (list, tuple)) else []
    cand_edge = _candidate_edge_observation(candidate)
    if is_shared_cdn_or_platform_cert(
        subject_org=cand_org if isinstance(cand_org, str) else None,
        sans=cand_sans_list,
        edge_provider_observation=cand_edge,
    ):
        return strong_signals, []

    ref_cert = _verified_cert_fields(reference)
    ref_sha = str(ref_cert.get("certificate_sha256") or "").lower() if ref_cert is not None else ""
    cand_sha = str(cand_cert.get("certificate_sha256") or "").lower()
    if (
        ref_cert is not None
        and re.fullmatch(r"[0-9a-f]{64}", ref_sha)
        and ref_sha == cand_sha
    ):
        ref_subj = ref_cert.get("certificate_subject")
        ref_org = (
            ref_subj.get("organization")
            or ref_subj.get("organizationName")
            or ref_subj.get("O")
            if isinstance(ref_subj, Mapping)
            else None
        )
        ref_sans = ref_cert.get("certificate_san") or ()
        ref_sans_list = [str(s) for s in ref_sans] if isinstance(ref_sans, (list, tuple)) else []
        if not is_shared_cdn_or_platform_cert(
            subject_org=ref_org if isinstance(ref_org, str) else None,
            sans=ref_sans_list,
            edge_provider_observation=_candidate_edge_observation(reference),
        ):
            strong_signals.append("tls_cert_fingerprint_match")

    ref_request = reference.get("request")
    ref_host = str(ref_request.get("host") or "") if isinstance(ref_request, Mapping) else ""
    if ref_host and san_matches_host(ref_host, cand_sans_list):
        strong_signals.append("tls_san_covers_reference_host")
    if strong_signals and _sni_differential_observed(candidate, cand_cert):
        strong_signals.append("tls_sni_differential_observed")
    stack_signals = _tls_stack_signals(reference, candidate, ref_cert, cand_cert)
    return strong_signals, stack_signals


def _representation_header_signals(reference: Mapping[str, Any], candidate: Mapping[str, Any]) -> list[str]:
    """Representation metadata headers folded into the body_match family (no independent confirmation vote)."""
    signals: list[str] = []
    ref_hdrs = _characteristic_headers(_normalize_headers(
        reference.get("characteristic_headers") or reference.get("response_headers")
    ))
    cand_hdrs = _characteristic_headers(_normalize_headers(
        candidate.get("characteristic_headers") or candidate.get("response_headers")
    ))
    ref_etag = ref_hdrs.get("etag", "").strip()
    cand_etag = cand_hdrs.get("etag", "").strip()
    if ref_etag and ref_etag == cand_etag and ref_etag not in {'""', "''"}:
        signals.append("header_etag_match")
    ref_lm = ref_hdrs.get("last-modified", "").strip()
    cand_lm = cand_hdrs.get("last-modified", "").strip()
    if ref_lm and ref_lm == cand_lm:
        signals.append("header_last_modified_match")
    return signals


def _header_or_host_signals(reference: Mapping[str, Any], candidate: Mapping[str, Any]) -> list[str]:
    """Origin/routing signals independent of representation bytes (excludes ETag/Last-Modified)."""
    signals: list[str] = []
    ref_hdrs = _characteristic_headers(_normalize_headers(
        reference.get("characteristic_headers") or reference.get("response_headers")
    ))
    cand_hdrs = _characteristic_headers(_normalize_headers(
        candidate.get("characteristic_headers") or candidate.get("response_headers")
    ))
    for key in sorted(set(ref_hdrs) & set(cand_hdrs)):
        if key.startswith(_OBJSTORE_HEADER_PREFIXES) and key not in _OBJSTORE_PER_REQ_HEADERS:
            if ref_hdrs[key] and ref_hdrs[key] == cand_hdrs[key]:
                signals.append(f"header_objstore_match:{key}")
                break
    host_compare = candidate.get("host_compare")
    hc_outcome = (
        candidate.get("host_compare_outcome")
        or (host_compare.get("outcome") if isinstance(host_compare, Mapping) else None)
    )
    if hc_outcome == "content_difference_observed":
        signals.append("host_compare_content_difference")
    return signals


def compare_resources(reference: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    """Evaluate bounded multi-signal origin corroboration across independent endpoints."""
    result: dict[str, Any] = {"status": "inconclusive", "origin_status": "not_confirmed",
                              "scope": "specified_resource_only", "reasons": [],
                              "matched_signals": []}
    for label, row in (("reference", reference), ("candidate", candidate)):
        if row.get("status") != "observed" or not row.get("body_complete"):
            result["reasons"].append(f"{label}:failed_or_incomplete")
        if (
            row.get("representation_complete") is False
            or not is_identity_content_encoding(row.get("response_headers"))
            or not is_identity_content_encoding(row.get("characteristic_headers"))
        ):
            result["reasons"].append(f"{label}:unexpected_content_encoding")
        http_status = row.get("http_status")
        body_bytes = row.get("body_bytes")
        if (
            type(http_status) is not int
            or not (200 <= http_status < 300)
            or http_status == 206
            or type(body_bytes) is not int
            or body_bytes <= 0
        ):
            result["reasons"].append(f"{label}:requires_nonempty_200_response")
        if not re.fullmatch(r"[0-9a-f]{64}", str(row.get("body_sha256", ""))):
            result["reasons"].append(f"{label}:missing_body_digest")
    ref_ip = reference.get("connected_ip") or reference.get("peer_ip")
    cand_ip = candidate.get("connected_ip") or candidate.get("peer_ip")
    if not ref_ip or not cand_ip or ref_ip == cand_ip:
        result["reasons"].append("same_network_endpoint_not_independent")
    if result["reasons"]:
        error_page = _error_page_corroboration(reference, candidate)
        if error_page is not None:
            result["error_page"] = error_page
            result["reasons"].append(error_page["reason"])
        return result

    cand_edge = _candidate_edge_observation(candidate)
    if cand_edge is not None:
        result["reasons"] = ["candidate_is_cdn_edge"]
        result["candidate_edge_provider"] = str(cand_edge.get("name") or "")
        return result

    body_match = (
        reference.get("body_sha256") == candidate.get("body_sha256")
        and reference.get("body_bytes") == candidate.get("body_bytes")
    )
    strong_tls_signals, tls_stack_signals = _cert_signals(reference, candidate)
    tls_match = bool(strong_tls_signals)
    repr_header_signals = _representation_header_signals(reference, candidate)
    header_signals = _header_or_host_signals(reference, candidate)
    header_or_host_match = bool(header_signals)

    matched_signals: list[str] = []
    if body_match:
        matched_signals.append("body_sha256_match")
        # ETag and Last-Modified belong to the body_match representation family
        # and cannot cast an independent second confirmation vote.
        matched_signals.extend(repr_header_signals)
    matched_signals.extend(strong_tls_signals)
    if tls_match:
        # Stack fingerprints (JA4S/JA4X/ALPN/QUIC) stay within the single tls family
        # and are never allowed to forge confirmed without a strong binding signal.
        matched_signals.extend(tls_stack_signals)
    matched_signals.extend(header_signals)

    signal_count = int(body_match) + int(tls_match) + int(header_or_host_match)
    result["matched_signals"] = matched_signals
    if tls_stack_signals:
        result["tls_stack_signals"] = tls_stack_signals
    result["signal_summary"] = {
        "body_match": body_match,
        "tls_match": tls_match,
        "header_or_host_match": header_or_host_match,
    }
    if body_match and signal_count >= 2:
        result.update(
            status="resource_match",
            origin_status="confirmed",
            reasons=["independent_multi_signal_origin_corroborated", *matched_signals],
        )
    elif signal_count >= 1:
        status = "resource_match" if body_match else ("tls_match" if tls_match else "content_differs")
        reasons = (
            ["same_complete_body_sha256", "single_signal_requires_corroboration"]
            if body_match
            else (
                ["resource_body_differs_cannot_confirm", *matched_signals]
                if signal_count >= 2
                else ["single_signal_requires_corroboration", *matched_signals]
            )
        )
        result.update(status=status, origin_status="candidate_matched", reasons=reasons)
    else:
        result.update(
            status="content_differs",
            origin_status="mismatch",
            reasons=["distinct_endpoint_body_differs_without_cert_or_header_match"],
        )
    return result


def run_check(plan: dict[str, Any], out: Path) -> Path:
    """Produce a new evidence directory; no existing report or frozen package is changed."""
    directory = out / ("origin-check-" + uuid4().hex)
    directory.mkdir(parents=True, exist_ok=False)
    ref_host = str(plan["reference"].get("host") or "")
    results = {
        "reference": fetch_resource(plan["reference"], directory, "reference"),
        "candidate": fetch_resource(plan["candidate"], directory, "candidate", reference_host=ref_host),
    }
    assessment = compare_resources(results["reference"], results["candidate"])
    report = {**plan, "status": "executed", "origin_status": assessment["origin_status"],
              "observations": results, "assessment": assessment}
    report_path = directory / "origin-check.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in directory.iterdir() if path.is_file()}
    (directory / "SHA256.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return report_path

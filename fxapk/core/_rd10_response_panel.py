"""Offline HTTP response fingerprint classifier for weak technical candidates (RD10).

Pure Python stdlib inference module (zero third-party imports, zero pickle, zero network calls).
Produces strictly review-only weak heuristic candidates aligned with fxapk exposure boundaries:
  - decision_kind == "heuristic_candidate"
  - candidate_strength == "weak_candidate"
  - exposure_tier == 1
  - can_promote_closure is False
  - network_requests_made == 0
  - url_path_features_used is False

Zero URL-path features and zero raw response/header/cookie/body or secret echoes:
classification relies solely on generic bounded features extracted from existing
authorized archived response metadata or synthetic fixtures (status bucket, ordered
canonical header bigrams, cookie names only, bounded HTML DOM skeleton, and JSON
key-set/envelope morphology).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import math
import re
import threading
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from importlib import resources
from itertools import islice
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "fxapk.rd10.panel_payment_fp.v1"
RULES_FILENAME = "panel_payment_fingerprints.v1.json"

CLASSES: tuple[str, ...] = (
    "benign_or_default",
    "admin_panel_candidate",
    "fourth_party_payment_candidate",
    "private_kefu_candidate",
)

POSITIVE_CLASSES: tuple[str, ...] = (
    "admin_panel_candidate",
    "fourth_party_payment_candidate",
    "private_kefu_candidate",
)

BENIGN_LABEL = "benign_or_default"
DECISION_KIND = "heuristic_candidate"
CANDIDATE_STRENGTH = "weak_candidate"
WEAK_CANDIDATE_TIER = 1
WEIGHT_SCALE = 1_000_000

INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1

# Bounded extraction limits (linear time, ReDoS-safe, memory-bounded)
MAX_HEADERS = 64
MAX_HEADER_NAME_LEN = 128
MAX_HEADER_VALUE_LEN = 2048
MAX_SET_COOKIE_HEADERS = 32
MAX_BODY_CHARS = 256 * 1024
_MAX_HTML_PREFIX = 8192
MAX_JSON_BYTES = 256 * 1024
MAX_JSON_DEPTH = 12
MAX_JSON_KEYS_PER_OBJECT = 64
MAX_HTML_ASSET_TAGS = 64
MAX_HTML_INPUT_TAGS = 64
MAX_HTML_DIV_MOUNTS = 32
MAX_TITLE_CHARS = 256
MAX_INLINE_SCRIPT_CHARS = 16 * 1024
MAX_ACTIVE_FEATURES = 128
MAX_MATCHED_SIGNALS = 8
MAX_ARCHIVED_RESPONSE_RECORDS = 256
MAX_HAR_ENTRIES = 1000
MAX_HAR_RAW_BYTES = 8 * 1024 * 1024
MAX_HAR_TOTAL_BODY_BYTES = 4 * 1024 * 1024

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_TOKEN_RE = re.compile(r"[^a-z0-9_-]+")
_SAFE_KEY_RE = re.compile(r"[^a-z0-9_]+")
_MSG_URL_RE = re.compile(r"(?:https?|wss?)://[^\s\"'<>)\[\]]+", re.IGNORECASE)
_MSG_HTTP_ROUTE_RE = re.compile(
    r"\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\s+[^\s\"'<>)\[\]]+"
)
_MSG_PATH_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_.])/(?:[^\s\"'<>)\[\]]*)")

_CANONICAL_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "access-control-allow-credentials",
        "access-control-allow-headers",
        "access-control-allow-origin",
        "access-control-expose-headers",
        "cache-control",
        "cf-cache-status",
        "cf-ray",
        "connection",
        "content-length",
        "content-security-policy",
        "content-type",
        "date",
        "etag",
        "expires",
        "last-modified",
        "location",
        "pragma",
        "referrer-policy",
        "server",
        "set-cookie",
        "strict-transport-security",
        "upgrade",
        "vary",
        "via",
        "www-authenticate",
        "x-admin-auth",
        "x-amz-cf-id",
        "x-amz-request-id",
        "x-aspnet-version",
        "x-bt-panel",
        "x-cache",
        "x-captcha-uuid",
        "x-chat-session",
        "x-content-type-options",
        "x-correlation-id",
        "x-csrf-token",
        "x-envoy-upstream-service-time",
        "x-frame-options",
        "x-gateway-trace",
        "x-inertia",
        "x-kefu-node",
        "x-mch-trace",
        "x-merchant-sign",
        "x-nextjs-cache",
        "x-panel-ver",
        "x-pay-sign",
        "x-powered-by",
        "x-ratelimit-limit",
        "x-request-id",
        "x-runtime",
        "x-served-by",
        "x-think-trace",
        "x-trace-id",
        "x-vercel-id",
        "x-ws-upgrade",
        "x-xsrf-token",
        "x-xss-protection",
    }
)

GENERIC_STANDARD_HEADERS: tuple[str, ...] = (
    "cache-control",
    "cf-cache-status",
    "cf-ray",
    "connection",
    "content-length",
    "content-type",
    "date",
    "etag",
    "last-modified",
    "location",
    "server",
    "set-cookie",
    "strict-transport-security",
    "vary",
    "via",
    "www-authenticate",
    "x-amz-cf-id",
    "x-amz-request-id",
    "x-cache",
    "x-content-type-options",
    "x-envoy-upstream-service-time",
    "x-frame-options",
    "x-powered-by",
    "x-request-id",
    "x-served-by",
)

GENERIC_SERVER_BANNERS: tuple[str, ...] = (
    "hdr_srv:nginx",
    "hdr_srv:apache",
    "hdr_srv:cloudflare",
    "hdr_srv:openresty",
    "hdr_srv:iis",
    "hdr_srv:envoy",
    "hdr_srv:caddy",
    "hdr_srv:tengine",
    "hdr_srv:cloudfront",
)

GENERIC_STATUS_FEATURES: tuple[str, ...] = (
    "status:200",
    "status:302",
    "status:401",
    "status:403",
    "status:404",
    "status:500",
    "status:other",
)

GENERIC_AUX_FEATURES: tuple[str, ...] = (
    "asset:apache_address",
    "asset:cf_error_panel",
    "asset:cloudfront_default",
    "asset:iis_default",
    "asset:nginx_default_hr",
    "asset:openresty_default",
    "asset:proxy_default",
    "asset:tengine_default",
    "ck:__cf_bm",
    "ck:__cfduid",
    "ck:_cfuvid",
    "ck:cf_clearance",
    "ck_pat:benign_infra",
    "dom_title:benign_portal",
    "dom_title:cdn_error",
    "dom_title:generic_http_error",
    "hdr_auth:basic",
    "hdr_auth:bearer",
    "hdr_auth:realm",
    "hdr_ct:html",
    "hdr_ct:json",
    "hdr_ct:plain",
    "hdr_has:cf-ray",
    "hdr_has:location",
    "hdr_has:x-amz-cf-id",
    "hdr_has:x-envoy",
    "hdr_xpb:aspnet",
)

_ASSET_LINK_REL_TOKENS: frozenset[str] = frozenset(
    {
        "stylesheet",
        "icon",
        "shortcut",
        "preload",
        "modulepreload",
        "apple-touch-icon",
    }
)

_KNOWN_COOKIE_NAMES: frozenset[str] = frozenset(
    {
        "__cf_bm",
        "__cfduid",
        "_cfuvid",
        "_ga",
        "_gid",
        "admin_sess",
        "admin_sid",
        "admin_token",
        "agent_sid",
        "awsalb",
        "awsalbcors",
        "backend_sid",
        "bt_session",
        "bt_user_info",
        "cart_id",
        "cashier_sid",
        "cashier_token",
        "cf_clearance",
        "channel_sid",
        "chat_sid",
        "chat_vid",
        "cms_admin_sid",
        "connect_sid",
        "cs_inbox_vid",
        "cs_visitor_sid",
        "csrftoken",
        "fa_admin_token",
        "fa_keeplogin",
        "fastadmin_sid",
        "filament_session",
        "gw_session",
        "gw_worker_vid",
        "im_visitor_id",
        "jeecg_token",
        "jsessionid",
        "kefu_sid",
        "kefu_token",
        "kefu_vid",
        "kf_session",
        "laravel_session",
        "layim_sid",
        "layim_uid",
        "livechat_vid",
        "locale",
        "mch_sess",
        "mch_session",
        "merchant_sid",
        "mgmt_session",
        "next-auth_session-token",
        "nova_session",
        "oauth_state",
        "oidc_state",
        "ops_admin_sid",
        "otc_cashier_sid",
        "panel_session",
        "pay_order_sid",
        "pay_session",
        "phpsessid",
        "prefs",
        "ruoyi_token",
        "sanctum_token",
        "sessionid",
        "settle_sid",
        "sys_token",
        "think_lang",
        "think_var",
        "thinkadmin_sid",
        "usdt_settle_sid",
        "visiter_id",
        "visitor_id",
        "visitor_sid",
        "vue_admin_token",
        "xsrf-token",
        "yii_admin_sid",
    }
)

_CANONICAL_JSON_KEYS: frozenset[str] = frozenset(
    {
        "admin_id",
        "admin_name",
        "agent_id",
        "agent_name",
        "agent_online",
        "amount",
        "auth_expired",
        "auto_reply",
        "avatar",
        "bind_uid",
        "bt_status",
        "business_id",
        "callback_url",
        "captcha_enabled",
        "captcha_id",
        "captcha_img",
        "cashier_url",
        "chain_type",
        "channel_code",
        "channel_id",
        "channel_status",
        "chat_id",
        "client_id",
        "code",
        "correlation_id",
        "daifu_status",
        "data",
        "dept_id",
        "detail",
        "dispatch_jump",
        "documentation_url",
        "err_code",
        "error",
        "error_description",
        "error_uri",
        "errors",
        "exception",
        "expire_seconds",
        "extensions",
        "fee_rate",
        "gateway_url",
        "greeting",
        "group_id",
        "has_more",
        "health",
        "heartbeat_interval",
        "img",
        "input",
        "instance",
        "items",
        "kefu_id",
        "loc",
        "locations",
        "login_url",
        "mch_id",
        "mch_no",
        "mchid",
        "menus",
        "merchant_id",
        "merchant_no",
        "message",
        "msg",
        "need_google_auth",
        "next_cursor",
        "nick_name",
        "notify_url",
        "offline_tip",
        "ok",
        "online_agents",
        "order_no",
        "order_status",
        "out_trade_no",
        "page",
        "page_size",
        "panel_ver",
        "path",
        "pay_link",
        "pay_status",
        "pay_type",
        "pay_url",
        "payout_no",
        "permissions",
        "qr_code",
        "qrcode_url",
        "queue_pos",
        "real_amount",
        "request_id",
        "ret_code",
        "ret_msg",
        "return_url",
        "role_id",
        "roles",
        "room_id",
        "safe_entry",
        "seller_code",
        "service_id",
        "session_id",
        "settle_type",
        "shop_id",
        "sign",
        "sign_type",
        "site_unbound",
        "socket_url",
        "status",
        "sys_config",
        "sys_order_no",
        "time",
        "timestamp",
        "title",
        "token_expire",
        "total",
        "trace",
        "trace_id",
        "trade_no",
        "trade_status",
        "transfer_status",
        "type",
        "unread_count",
        "uptime",
        "url",
        "usdt_address",
        "usdt_amount",
        "usdt_rate",
        "uuid",
        "version",
        "visiter_id",
        "visitor_id",
        "wait",
        "welcome_msg",
        "ws_url",
        "wss_url",
    }
)

_ADMIN_JSON_SIGNAL_KEYS: frozenset[str] = frozenset(
    {
        "admin_id",
        "admin_name",
        "auth_expired",
        "bt_status",
        "captcha_enabled",
        "captcha_id",
        "captcha_img",
        "dept_id",
        "dispatch_jump",
        "login_url",
        "menus",
        "need_google_auth",
        "panel_ver",
        "permissions",
        "role_id",
        "roles",
        "safe_entry",
        "site_unbound",
        "sys_config",
    }
)

_PAYMENT_JSON_SIGNAL_KEYS: frozenset[str] = frozenset(
    {
        "cashier_url",
        "chain_type",
        "channel_code",
        "channel_id",
        "channel_status",
        "daifu_status",
        "expire_seconds",
        "fee_rate",
        "mch_id",
        "mch_no",
        "mchid",
        "merchant_id",
        "merchant_no",
        "notify_url",
        "order_status",
        "out_trade_no",
        "pay_link",
        "pay_status",
        "pay_type",
        "pay_url",
        "payout_no",
        "qr_code",
        "qrcode_url",
        "real_amount",
        "settle_type",
        "sign_type",
        "sys_order_no",
        "trade_no",
        "trade_status",
        "transfer_status",
        "usdt_address",
        "usdt_amount",
        "usdt_rate",
    }
)

_PAYMENT_MCH_KEYS: frozenset[str] = frozenset(
    {"mch_id", "mch_no", "mchid", "merchant_id", "merchant_no"}
)

_PAYMENT_PAIR_COMPANIONS: frozenset[str] = frozenset(
    {
        "cashier_url",
        "channel_code",
        "channel_status",
        "daifu_status",
        "notify_url",
        "order_status",
        "out_trade_no",
        "pay_status",
        "pay_url",
        "payout_no",
        "qrcode_url",
        "settle_type",
        "sign",
        "sign_type",
        "trade_no",
        "trade_status",
        "transfer_status",
        "usdt_address",
        "usdt_rate",
    }
)

_KEFU_JSON_SIGNAL_KEYS: frozenset[str] = frozenset(
    {
        "agent_id",
        "agent_name",
        "agent_online",
        "auto_reply",
        "bind_uid",
        "business_id",
        "chat_id",
        "gateway_url",
        "greeting",
        "heartbeat_interval",
        "kefu_id",
        "offline_tip",
        "online_agents",
        "queue_pos",
        "seller_code",
        "service_id",
        "socket_url",
        "visiter_id",
        "visitor_id",
        "welcome_msg",
        "ws_url",
        "wss_url",
    }
)

_KEFU_WS_KEYS: frozenset[str] = frozenset(
    {"gateway_url", "socket_url", "ws_url", "wss_url"}
)
_KEFU_ACTOR_KEYS: frozenset[str] = frozenset(
    {
        "agent_id",
        "agent_online",
        "bind_uid",
        "business_id",
        "client_id",
        "kefu_id",
        "online_agents",
        "seller_code",
        "service_id",
        "visiter_id",
        "visitor_id",
    }
)

_REVIEW_NOTES: dict[str, str] = {
    "benign_or_default": (
        "Offline weak-candidate screen did not cross any panel/payment/livechat margin gate; "
        "response appears generic or standard web/API infrastructure."
    ),
    "admin_panel_candidate": (
        "Offline weak technical candidate matching administrative console response morphology; "
        "review-only and neither ownership proof nor access/exploit guidance."
    ),
    "fourth_party_payment_candidate": (
        "Offline weak technical candidate matching aggregate payment/cashier gateway response "
        "morphology; review-only and neither ownership proof nor access/exploit guidance."
    ),
    "private_kefu_candidate": (
        "Offline weak technical candidate matching self-hosted livechat/visitor gateway response "
        "morphology; review-only and neither ownership proof nor access/exploit guidance."
    ),
}


def _reject_nonfinite(_token: str) -> NoReturn:
    raise ValueError("non-finite JSON constant is not permitted")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        _reject_nonfinite(token)
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate JSON object key is not permitted")
        out[k] = v
    return out


def _assert_decoded_nfc(root: Any) -> None:
    stack: list[Any] = [root]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            if not unicodedata.is_normalized("NFC", node):
                raise ValueError("decoded JSON contains non-NFC string")
        elif isinstance(node, Mapping):
            for k, v in node.items():
                if isinstance(k, str) and not unicodedata.is_normalized("NFC", k):
                    raise ValueError("decoded JSON contains non-NFC key")
                stack.append(v)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)


def _validate_har_object(root: Any) -> None:
    """Reject oversized decoded offline data before normalizing or expanding it."""
    remaining_nodes = 200_000
    remaining_chars = MAX_HAR_RAW_BYTES

    def visit(node: Any, depth: int) -> None:
        nonlocal remaining_nodes, remaining_chars
        remaining_nodes -= 1
        if remaining_nodes < 0 or depth > 32:
            raise ValueError("HAR object graph exceeds safety traversal limit")
        if isinstance(node, str):
            remaining_chars -= len(node)
            if remaining_chars < 0:
                raise ValueError("HAR decoded strings exceed safety character budget")
            if not unicodedata.is_normalized("NFC", node):
                raise ValueError("decoded JSON contains non-NFC string or key")
        elif isinstance(node, float):
            if not math.isfinite(node):
                _reject_nonfinite("non-finite")
        elif isinstance(node, Mapping):
            if len(node) > remaining_nodes // 2:
                raise ValueError("HAR object graph exceeds safety traversal limit")
            for key, value in node.items():
                visit(key, depth + 1)
                visit(value, depth + 1)
        elif isinstance(node, (list, tuple)):
            if len(node) > remaining_nodes:
                raise ValueError("HAR object graph exceeds safety traversal limit")
            for item in node:
                visit(item, depth + 1)

    visit(root, 0)

def _nfc_text(text: str) -> str:
    if text.isascii():
        return text
    return unicodedata.normalize("NFC", text)


def _json_within_depth_limit(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch in "{[":
                depth += 1
                if depth > max_depth:
                    return False
            elif ch in "}]":
                depth -= 1
                if depth < 0:
                    return False
    return True


def _validate_int64(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or type(value) is not int:
        raise ValueError(f"{field_name} must be an integer")
    if value < INT64_MIN or value > INT64_MAX:
        raise ValueError(f"{field_name} exceeds signed int64 bounds")
    return value


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize object to compact, sorted-key, NFC-normalized UTF-8 JSON bytes."""
    text = json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return unicodedata.normalize("NFC", text).encode("utf-8")


def compute_model_self_sha256(payload: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 digest over model payload excluding self_sha256."""
    body = {k: v for k, v in payload.items() if k != "self_sha256"}
    return hashlib.sha256(canonical_json_bytes(body)).hexdigest()


def _normalize_header_list(raw_headers: Any) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(raw_headers, Mapping):
        for raw_name, raw_val in islice(raw_headers.items(), MAX_HEADERS):
            if len(pairs) >= MAX_HEADERS:
                break
            if not isinstance(raw_name, str):
                continue
            if isinstance(raw_val, (list, tuple)):
                for item in islice(raw_val, MAX_HEADERS):
                    if len(pairs) >= MAX_HEADERS:
                        break
                    if isinstance(item, str):
                        pairs.append((raw_name, item))
            elif isinstance(raw_val, str):
                pairs.append((raw_name, raw_val))
    elif isinstance(raw_headers, Sequence) and not isinstance(
        raw_headers, (str, bytes, bytearray)
    ):
        for entry in islice(raw_headers, MAX_HEADERS):
            if len(pairs) >= MAX_HEADERS:
                break
            if isinstance(entry, Mapping):
                name = entry.get("name")
                val = entry.get("value")
                if isinstance(name, str) and isinstance(val, str):
                    pairs.append((name, val))
            elif (
                isinstance(entry, Sequence)
                and not isinstance(entry, (str, bytes, bytearray))
                and len(entry) >= 2
                and isinstance(entry[0], str)
                and isinstance(entry[1], str)
            ):
                pairs.append((entry[0], entry[1]))
    out: list[tuple[str, str]] = []
    for name, val in pairs[:MAX_HEADERS]:
        clean_name = name[:MAX_HEADER_NAME_LEN].strip().lower()
        if not clean_name:
            continue
        clean_val = val[:MAX_HEADER_VALUE_LEN].strip()
        out.append((clean_name, clean_val))
    return out


def _status_bucket(raw_status: Any) -> str:
    if isinstance(raw_status, bool) or not isinstance(raw_status, int):
        return "status:other"
    if raw_status == 200:
        return "status:200"
    if raw_status in (301, 302, 303, 307, 308):
        return "status:302"
    if raw_status == 401:
        return "status:401"
    if raw_status == 403:
        return "status:403"
    if raw_status == 404:
        return "status:404"
    if raw_status in (500, 502, 503, 504):
        return "status:500"
    return "status:other"


def _extract_cookie_name(raw_cookie: str) -> str:
    """Extract only the cookie name from a Set-Cookie header or raw name, ignoring values."""
    first_part = raw_cookie[:MAX_HEADER_VALUE_LEN].split(";", 1)[0]
    name_part = first_part.split("=", 1)[0].strip().lower()
    if not name_part:
        return ""
    sanitized = _SAFE_TOKEN_RE.sub("_", name_part.replace(".", "_"))
    if not sanitized.strip("_"):
        return ""
    return sanitized[:48]


def _emit_cookie_features(cookie_name: str, feats: set[str]) -> None:
    if not cookie_name:
        return
    if cookie_name in _KNOWN_COOKIE_NAMES:
        feats.add(f"ck:{cookie_name}")
    if any(tok in cookie_name for tok in ("admin", "backend", "houtai", "panel", "mgmt")):
        feats.add("ck_pat:admin_like")
    if cookie_name.startswith("bt_") or "baota" in cookie_name:
        feats.add("ck_pat:bt_like")
        feats.add("ck_pat:admin_like")
    if "think" in cookie_name:
        feats.add("ck_pat:think_like")
    if any(tok in cookie_name for tok in ("laravel", "xsrf", "sanctum", "filament", "nova")):
        feats.add("ck_pat:laravel_like")
    if any(tok in cookie_name for tok in ("jeecg", "ruoyi", "fastadmin", "fa_")):
        feats.add("ck_pat:cn_admin_framework")
    if any(
        tok in cookie_name
        for tok in (
            "mch",
            "merchant",
            "cashier",
            "pay_order",
            "pay_sess",
            "daifu",
            "settle",
            "otc_",
        )
    ):
        feats.add("ck_pat:payment_like")
    if any(
        tok in cookie_name
        for tok in (
            "kefu",
            "visiter",
            "visitor",
            "layim",
            "livechat",
            "chat_vid",
            "kf_",
            "worker_vid",
            "inbox_vid",
        )
    ):
        feats.add("ck_pat:kefu_like")
    if any(
        tok in cookie_name
        for tok in ("cf_", "cfduid", "cfuvid", "awsalb", "next-auth", "oauth", "oidc", "cart_id")
    ):
        feats.add("ck_pat:benign_infra")


def _url_attr_path(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if not cleaned:
        return ""
    try:
        return urlsplit(cleaned).path.lower()
    except ValueError:
        return cleaned.split("#", 1)[0].split("?", 1)[0].lower()


class _ResponseHTMLSkeletonParser(HTMLParser):
    """Bounded, linear-time HTML skeleton extractor for offline HTTP response bodies."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.in_script = False
        self.in_address = False
        self.in_center = False
        self.title_chunks: list[str] = []
        self.title_len = 0
        self.script_chunks: list[str] = []
        self.script_len = 0
        self.address_chunks: list[str] = []
        self.center_chunks: list[str] = []
        self.has_hr = False
        self.has_form = False
        self.has_textarea = False
        self.has_password_input = False
        self.has_captcha_input = False
        self.has_otp_input = False
        self.has_pay_ui = False
        self.has_chat_ui = False
        self.has_benign_form = False
        self.mounts: list[str] = []
        self.assets: list[str] = []
        self.meta_pairs: list[tuple[str, str]] = []
        self._input_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map: dict[str, str] = {}
        for k, v in attrs:
            if isinstance(k, str):
                attr_map[k.lower()] = (v or "")[:512]

        if t == "title":
            self.in_title = True
        elif t == "script":
            raw_src = attr_map.get("src", "").strip()
            if raw_src:
                src_path = _url_attr_path(raw_src)
                if src_path and len(self.assets) < MAX_HTML_ASSET_TAGS:
                    self.assets.append(src_path)
            elif self.script_len < MAX_INLINE_SCRIPT_CHARS:
                self.in_script = True
        elif t == "link":
            rel_tokens = set(attr_map.get("rel", "").lower().split())
            href_path = _url_attr_path(attr_map.get("href", ""))
            if (
                href_path
                and (rel_tokens & _ASSET_LINK_REL_TOKENS)
                and len(self.assets) < MAX_HTML_ASSET_TAGS
            ):
                self.assets.append(href_path)
        elif t == "hr":
            self.has_hr = True
        elif t == "address":
            self.in_address = True
        elif t == "center":
            self.in_center = True
        elif t == "meta":
            mname = attr_map.get("name", "").strip().lower()
            mcontent = attr_map.get("content", "").strip().lower()
            if mname and len(self.meta_pairs) < 16:
                self.meta_pairs.append((mname, mcontent[:160]))
        elif t in ("div", "main", "section", "aside"):
            if len(self.mounts) < MAX_HTML_DIV_MOUNTS:
                div_id = attr_map.get("id", "").strip().lower()
                div_cls = attr_map.get("class", "").strip().lower()
                if div_id:
                    self.mounts.append(div_id)
                if div_cls:
                    self.mounts.append(div_cls)
            combined = f"{attr_map.get('id', '')} {attr_map.get('class', '')}".lower()
            if any(
                tok in combined
                for tok in ("qrcode", "cashier", "pay-amount", "usdt-addr", "countdown")
            ):
                self.has_pay_ui = True
            if any(
                tok in combined
                for tok in ("chat-msg", "chat-composer", "kefu-box", "layim", "visitor-msg")
            ):
                self.has_chat_ui = True
        elif t == "form":
            self.has_form = True
            combined = (
                f"{attr_map.get('id', '')} {attr_map.get('class', '')} "
                f"{attr_map.get('name', '')}"
            ).lower()
            if any(tok in combined for tok in ("search", "newsletter", "subscribe", "contact")):
                self.has_benign_form = True
        elif t == "textarea":
            self.has_textarea = True
            combined = (
                f"{attr_map.get('id', '')} {attr_map.get('class', '')} "
                f"{attr_map.get('name', '')} {attr_map.get('placeholder', '')}"
            ).lower()
            if any(
                tok in combined for tok in ("chat", "msg", "message", "kefu", "客服", "发送", "咨询")
            ):
                self.has_chat_ui = True
        elif t == "input":
            if self._input_count >= MAX_HTML_INPUT_TAGS:
                return
            self._input_count += 1
            itype = attr_map.get("type", "").strip().lower()
            combined = (
                f"{attr_map.get('name', '')} {attr_map.get('id', '')} "
                f"{attr_map.get('class', '')} {attr_map.get('placeholder', '')}"
            ).lower()
            if itype == "password":
                self.has_password_input = True
            if any(tok in combined for tok in ("captcha", "verify_code", "kaptcha", "vcode", "验证码")):
                self.has_captcha_input = True
            if any(tok in combined for tok in ("google_code", "totp", "otp_code", "mfa_code", "动态口令")):
                self.has_otp_input = True
            if any(
                tok in combined
                for tok in ("pay_amount", "order_amount", "usdt_addr", "trc20", "channel_code")
            ):
                self.has_pay_ui = True
            if any(tok in combined for tok in ("chat_input", "visitor_msg", "kefu_msg", "send_msg")):
                self.has_chat_ui = True
            if itype == "search" or any(
                tok in combined for tok in ("search", "newsletter", "subscribe")
            ):
                self.has_benign_form = True
        elif t in ("img", "canvas"):
            src_path = _url_attr_path(attr_map.get("src", ""))
            combined = f"{attr_map.get('id', '')} {attr_map.get('class', '')} {src_path}".lower()
            if any(tok in combined for tok in ("captcha", "verify", "kaptcha")):
                self.has_captcha_input = True
            if any(tok in combined for tok in ("qrcode", "pay_qr", "usdt_qr", "cashier_qr")):
                self.has_pay_ui = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "script":
            self.in_script = False
        elif t == "address":
            self.in_address = False
        elif t == "center":
            self.in_center = False

    def handle_data(self, data: str) -> None:
        if not data:
            return
        if self.in_title and self.title_len < MAX_TITLE_CHARS:
            piece = data[: MAX_TITLE_CHARS - self.title_len]
            self.title_chunks.append(piece)
            self.title_len += len(piece)
        elif self.in_script and self.script_len < MAX_INLINE_SCRIPT_CHARS:
            piece = data[: MAX_INLINE_SCRIPT_CHARS - self.script_len]
            self.script_chunks.append(piece)
            self.script_len += len(piece)
        elif self.in_address and len(self.address_chunks) < 8:
            self.address_chunks.append(data[:160])
        elif self.in_center and len(self.center_chunks) < 8:
            self.center_chunks.append(data[:160])


def _strip_echoed_routes(text: str) -> str:
    cleaned = _MSG_URL_RE.sub(" /", text)
    cleaned = _MSG_HTTP_ROUTE_RE.sub(" ", cleaned)
    cleaned = _MSG_PATH_TOKEN_RE.sub(" ", cleaned)
    return cleaned


def _extract_html_features(body: str, feats: set[str]) -> None:
    # Only use an inexpensive prefix. Avoid EOF recovery on incomplete markup.
    prefix = body[:_MAX_HTML_PREFIX]
    prefix_low = prefix.lower()
    if (
        prefix.count("<") > 256
        or prefix.count("&") > 256
        or "<!entity" in prefix_low
        or "<!attlist" in prefix_low
        or "<?xml" in prefix_low
    ):
        return
    parser = _ResponseHTMLSkeletonParser()
    try:
        parser.feed(prefix)
    except Exception:
        logger.debug("RD10 HTML skeleton parser skipped malformed markup")
        return

    raw_title = "".join(parser.title_chunks).strip()
    title = _strip_echoed_routes(raw_title).lower()
    inline_js = "".join(parser.script_chunks).lower()
    address_txt = _strip_echoed_routes(" ".join(parser.address_chunks)).lower()
    center_txt = _strip_echoed_routes(" ".join(parser.center_chunks)).lower()

    if title:
        if "fastadmin" in title:
            feats.add("dom_title:fastadmin")
        if "thinkadmin" in title or "thinkphp" in title:
            feats.add("dom_title:thinkphp")
        if any(
            tok in title
            for tok in ("宝塔", "baota", "bt-panel", "安全入口", "未绑定站点", "站点创建成功")
        ):
            feats.add("dom_title:baota")
        if "若依" in title or "ruoyi" in title:
            feats.add("dom_title:ruoyi")
        if "jeecg" in title:
            feats.add("dom_title:jeecg")
        if any(tok in title for tok in ("laravel", "filament", "nova")):
            feats.add("dom_title:laravel_admin")
        if any(
            tok in title
            for tok in (
                "后台",
                "管理系统",
                "管理控制台",
                "管理平台",
                "运维面板",
                "安全入口",
                "backstage",
                "admin console",
                "admin panel",
                "cms admin",
                "ops console",
            )
        ):
            feats.add("dom_title:admin_console")
        if any(
            tok in title
            for tok in (
                "收银台",
                "聚合支付",
                "聚合收银",
                "在线支付",
                "扫码支付",
                "cashier",
                "pay gateway",
            )
        ):
            feats.add("dom_title:cashier")
        if any(tok in title for tok in ("代付", "代收", "商户结算", "商户通道", "跑分", "承兑")):
            feats.add("dom_title:merchant_settle")
        if any(tok in title for tok in ("usdt", "trc20", "数字币收银", "otc")):
            feats.add("dom_title:usdt_cashier")
        if any(
            tok in title
            for tok in (
                "在线客服",
                "专属客服",
                "客服系统",
                "智能客服",
                "客服对话",
                "live chat",
                "customer service",
                "kefu",
                "workerman",
                "layim",
                "gofly",
            )
        ):
            feats.add("dom_title:kefu_chat")
        if "whitelabel error page" in title:
            feats.add("dom_title:whitelabel_error")
        if any(
            tok in title
            for tok in (
                "403 forbidden",
                "404 not found",
                "500 internal server error",
                "502 bad gateway",
                "503 service unavailable",
                "401 unauthorized",
                "302 found",
                "welcome to nginx",
                "apache2",
                "access denied",
                "iis windows server",
            )
        ):
            feats.add("dom_title:generic_http_error")
        if any(
            tok in title
            for tok in ("attention required", "cloudflare", "cloudfront", "direct ip access")
        ):
            feats.add("dom_title:cdn_error")
        if any(
            tok in title
            for tok in (
                "documentation",
                "api docs",
                "swagger",
                "blog",
                "help center",
                "status page",
                "storefront",
                "welcome",
                "home",
            )
        ):
            feats.add("dom_title:benign_portal")

    for raw_mount in parser.mounts:
        if raw_mount in ("app", "root") or " app " in f" {raw_mount} ":
            feats.add("dom_mount:app")
        if any(tok in raw_mount for tok in ("bt-box", "bt_box", "bt-login", "bt-panel", "baota")):
            feats.add("dom_mount:bt_box")
        if any(tok in raw_mount for tok in ("layim-root", "layim_root", "layim-chat", "layim")):
            feats.add("dom_mount:layim_root")
        if any(
            tok in raw_mount
            for tok in ("kefu-app", "kefu-box", "chat-widget", "visitor-chat", "im-chat")
        ):
            feats.add("dom_mount:kefu_wrap")
        if any(
            tok in raw_mount
            for tok in (
                "cashier-wrap",
                "cashier_wrap",
                "cashier-box",
                "pay-container",
                "usdt-pay",
                "order-pay",
            )
        ):
            feats.add("dom_mount:cashier_wrap")
        if any(
            tok in raw_mount
            for tok in (
                "admin-app",
                "admin-login",
                "bt-box",
                "bt_box",
                "bt-login",
                "bt-panel",
                "fastadmin",
                "ruoyi",
                "jeecg",
                "filament",
                "nova-app",
            )
        ):
            feats.add("dom_mount:admin_wrap")
        if any(
            tok in raw_mount
            for tok in ("__next", "__nuxt", "gatsby", "docs-root", "swagger-ui")
        ):
            feats.add("dom_mount:benign_spa")
        if any(tok in raw_mount for tok in ("cf-error-details", "cf-wrapper", "cf-alert")):
            feats.add("asset:cf_error_panel")

    for raw_asset in parser.assets:
        asset_path = _url_attr_path(raw_asset)
        if any(tok in asset_path for tok in ("require-backend", "require_backend", "backend-init")):
            feats.add("asset:require_backend")
        if any(
            tok in asset_path
            for tok in ("fastadmin", "/assets/js/require", "/assets/css/backend")
        ):
            feats.add("asset:fastadmin")
        if any(
            tok in asset_path
            for tok in ("thinkphp", "dispatch_jump", "think_trace", "thinkadmin")
        ):
            feats.add("asset:thinkphp_jump")
        if any(tok in asset_path for tok in ("ruoyi", "chunk-elementui", "vue-element-admin")):
            feats.add("asset:ruoyi_chunk")
        if any(tok in asset_path for tok in ("jeecg", "ant-design-jeecg")):
            feats.add("asset:jeecg_chunk")
        if any(
            tok in asset_path
            for tok in ("filament", "laravel-nova", "livewire", "inertia-admin")
        ):
            feats.add("asset:laravel_admin_asset")
        if any(
            tok in asset_path
            for tok in ("/static/bt", "bt_panel", "baota", "bt-public", "/static/js/bt")
        ):
            feats.add("asset:bt_static")
        if any(
            tok in asset_path
            for tok in ("workerman", "gatewayworker", "wm_ws", "gateway_ws")
        ):
            feats.add("asset:workerman_ws")
        if any(
            tok in asset_path
            for tok in (
                "kefu",
                "layim",
                "gofly",
                "livechat",
                "chat-widget",
                "wolive",
                "visiter",
            )
        ):
            feats.add("asset:kefu_widget")
        if any(
            tok in asset_path
            for tok in ("cashier", "pay-qr", "cashier_qr", "gateway-pay", "otc-pay", "usdt-pay")
        ):
            feats.add("asset:cashier_qr")
        if "cdn-cgi/styles" in asset_path or "cf-error" in asset_path:
            feats.add("asset:cf_error_panel")
        if any(
            tok in asset_path
            for tok in ("/_next/static/", "/_nuxt/", "swagger-ui", "redoc", "docusaurus", "mkdocs")
        ):
            feats.add("asset:benign_static")

    body_head_2k = body[:2048].lower()
    if parser.has_hr and "nginx" in center_txt:
        feats.add("asset:nginx_default_hr")
    if parser.has_hr and "openresty" in center_txt:
        feats.add("asset:openresty_default")
    if "apache" in address_txt:
        feats.add("asset:apache_address")
    if "tengine" in center_txt or "powered by tengine" in body_head_2k:
        feats.add("asset:tengine_default")
    if "generated by cloudfront" in body_head_2k:
        feats.add("asset:cloudfront_default")
    if "internet information services" in body_head_2k or "iis detailed error" in body_head_2k:
        feats.add("asset:iis_default")
    if "cloudflare ray id" in body[:4096].lower():
        feats.add("asset:cf_error_panel")
    if any(tok in body[:1024].lower() for tok in ("envoy", "caddy")) and len(body) < 2048:
        feats.add("asset:proxy_default")

    if parser.has_password_input and parser.has_captcha_input:
        feats.add("dom_form:captcha_login")
    if parser.has_password_input and parser.has_otp_input:
        feats.add("dom_form:admin_auth_form")
    if parser.has_pay_ui:
        feats.add("dom_form:qr_pay_amount")
    if parser.has_chat_ui and (parser.has_textarea or parser.has_form):
        feats.add("dom_form:chat_composer")
    if (
        parser.has_benign_form
        and not parser.has_password_input
        and not parser.has_pay_ui
        and not parser.has_chat_ui
    ):
        feats.add("dom_form:benign_form")

    for mname, mcontent in parser.meta_pairs:
        if mname == "csrf-token":
            feats.add("dom_meta:csrf_token")
        elif mname == "generator" and any(
            tok in mcontent
            for tok in ("wordpress", "hugo", "docusaurus", "mkdocs", "gatsby", "next")
        ):
            feats.add("dom_meta:benign_generator")

    if inline_js:
        if any(
            tok in inline_js
            for tok in ("require.config", "moduleurl", "controllername", "fastadmin")
        ):
            feats.add("dom_js:admin_boot_cfg")
        if ("new websocket" in inline_js or "wss://" in inline_js or "ws://" in inline_js) and any(
            tok in inline_js
            for tok in ("visitor", "visiter", "kefu", "agent", "business_id", "layim", "workerman")
        ):
            feats.add("dom_js:kefu_ws_boot")
        if "workerman" in inline_js or "gatewayworker" in inline_js:
            feats.add("asset:workerman_ws")
        if any(
            tok in inline_js
            for tok in (
                "pay_url",
                "qrcode_url",
                "usdt_address",
                "cashier_url",
                "mch_id",
                "merchant_no",
                "trc20",
            )
        ):
            feats.add("dom_js:cashier_boot_cfg")
        if "__next_data__" in inline_js or "__nuxt__" in inline_js:
            feats.add("dom_js:benign_hydration")


def _normalize_json_key(raw_key: str) -> str:
    low = _nfc_text(raw_key).strip().lower().replace("-", "_").replace(".", "_")
    return _SAFE_KEY_RE.sub("_", low).strip("_")[:40]


def _collect_json_keys(obj: Mapping[str, Any]) -> tuple[set[str], set[str]]:
    top_keys: set[str] = set()
    all_keys: set[str] = set()
    for idx, (k, v) in enumerate(obj.items()):
        if idx >= MAX_JSON_KEYS_PER_OBJECT:
            break
        if not isinstance(k, str):
            continue
        nk = _normalize_json_key(k)
        if not nk:
            continue
        top_keys.add(nk)
        all_keys.add(nk)
        if isinstance(v, Mapping):
            for nidx, sub_k in enumerate(v.keys()):
                if nidx >= MAX_JSON_KEYS_PER_OBJECT:
                    break
                if isinstance(sub_k, str):
                    nsk = _normalize_json_key(sub_k)
                    if nsk:
                        all_keys.add(nsk)
    return top_keys, all_keys


def _extract_json_features(body: str, feats: set[str]) -> None:
    if not body or len(body) > MAX_JSON_BYTES:
        return
    if len(body.encode("utf-8", errors="surrogatepass")) > MAX_JSON_BYTES:
        return
    if not unicodedata.is_normalized("NFC", body):
        return
    trimmed = body.strip()
    if not trimmed:
        return
    if not (trimmed.startswith("{") and trimmed.endswith("}")):
        return
    if not _json_within_depth_limit(trimmed, MAX_JSON_DEPTH):
        return
    try:
        parsed = json.loads(
            trimmed,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
        _assert_decoded_nfc(parsed)
    except (ValueError, RecursionError):
        return
    if not isinstance(parsed, Mapping):
        return

    top_keys, all_keys = _collect_json_keys(parsed)
    canonical_top = sorted(k for k in top_keys if k in _CANONICAL_JSON_KEYS)
    canonical_all = {k for k in all_keys if k in _CANONICAL_JSON_KEYS}

    for key in canonical_all:
        feats.add(f"jk:{key}")

    if len(canonical_top) >= 2:
        sig = "_".join(canonical_top[:6])
        feats.add(f"jksig:{sig}")

    if {"code", "msg", "wait", "url"}.issubset(canonical_all):
        feats.add("jenv:thinkphp_jump")
    if ({"code", "msg"} & canonical_all or "message" in canonical_all) and (
        canonical_all & _ADMIN_JSON_SIGNAL_KEYS
    ):
        feats.add("jenv:admin_auth_envelope")
    if "message" in canonical_all and (
        "errors" in canonical_all or "exception" in canonical_all
    ):
        feats.add("jenv:laravel_envelope")

    pay_hits = canonical_all & _PAYMENT_JSON_SIGNAL_KEYS
    if len(pay_hits) >= 2:
        feats.add("jenv:payment_gateway_envelope")
    if (canonical_all & _PAYMENT_MCH_KEYS) and (canonical_all & _PAYMENT_PAIR_COMPANIONS):
        feats.add("jenv:payment_mch_pair")

    kefu_hits = canonical_all & _KEFU_JSON_SIGNAL_KEYS
    if len(kefu_hits) >= 2:
        feats.add("jenv:kefu_envelope")
    if (canonical_all & _KEFU_WS_KEYS) and (canonical_all & _KEFU_ACTOR_KEYS):
        feats.add("jenv:kefu_ws_pair")

    if {"type", "title"}.issubset(top_keys) and bool(
        {"detail", "status", "instance"} & top_keys
    ):
        feats.add("jenv:rfc7807_problem")
    raw_errors = parsed.get("errors")
    if isinstance(raw_errors, list) and raw_errors and isinstance(raw_errors[0], Mapping):
        first_err = raw_errors[0]
        if "message" in first_err and (
            "locations" in first_err
            or "path" in first_err
            or "extensions" in first_err
        ):
            feats.add("jenv:graphql_response")
    if "error" in top_keys and "error_description" in top_keys:
        feats.add("jenv:oauth2_error")
    if {"timestamp", "status", "error", "path"}.issubset(top_keys):
        feats.add("jenv:spring_boot_error")
    raw_detail = parsed.get("detail")
    if isinstance(raw_detail, list) and raw_detail and isinstance(raw_detail[0], Mapping):
        if {"loc", "msg", "type"}.issubset(raw_detail[0].keys()):
            feats.add("jenv:fastapi_validation")
    if "items" in top_keys and bool(
        {"total", "next_cursor", "page_size", "has_more"} & top_keys
    ):
        feats.add("jenv:rest_paginated")
    if bool({"status", "health"} & top_keys) and bool({"version", "uptime"} & top_keys):
        feats.add("jenv:health_endpoint")

    msg_val = ""
    for candidate_key in ("msg", "message", "ret_msg", "error", "error_description"):
        val = parsed.get(candidate_key)
        if isinstance(val, str):
            sanitized_msg = _strip_echoed_routes(_nfc_text(val[:256])).lower()
            msg_val = f"{msg_val} {sanitized_msg}"
    if msg_val:
        if "csrf" in msg_val or "unauthenticated" in msg_val:
            feats.add("jval:unauthenticated")
        if "invalid sign" in msg_val or "sign error" in msg_val or "签名错误" in msg_val:
            feats.add("jval:invalid_sign")
        if "merchant" in msg_val or "商户" in msg_val or "通道" in msg_val:
            feats.add("jval:merchant_err")
        if "agent" in msg_val or "kefu" in msg_val or "客服" in msg_val or "visitor" in msg_val:
            feats.add("jval:agent_status")
        if "captcha" in msg_val or "验证码" in msg_val:
            feats.add("jval:captcha_err")
        if "unbound" in msg_val or "未绑定" in msg_val or "安全入口" in msg_val:
            feats.add("jval:site_unbound")


def extract_response_features(record: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract deterministic, bounded offline features strictly from HTTP response metadata.

    Request URL/path fields (if present on record) are intentionally ignored.
    """
    if not isinstance(record, Mapping):
        raise TypeError("record must be a mapping")

    feats: set[str] = set()

    raw_status = record.get("status_code")
    if raw_status is None:
        raw_status = record.get("status")
    feats.add(_status_bucket(raw_status))

    headers = _normalize_header_list(record.get("headers"))
    canonical_seq: list[str] = []
    set_cookie_count = 0
    content_type_low = ""

    for hname, hval in headers:
        if hname in _CANONICAL_HEADER_NAMES:
            if not canonical_seq or canonical_seq[-1] != hname:
                canonical_seq.append(hname)
        low_val = hval.lower()

        if hname == "server":
            if "nginx" in low_val:
                feats.add("hdr_srv:nginx")
            if "apache" in low_val:
                feats.add("hdr_srv:apache")
            if "cloudflare" in low_val:
                feats.add("hdr_srv:cloudflare")
            if "openresty" in low_val:
                feats.add("hdr_srv:openresty")
            if "baota" in low_val or "bt-panel" in low_val or "bt_panel" in low_val:
                feats.add("hdr_srv:baota")
            if "tengine" in low_val:
                feats.add("hdr_srv:tengine")
            if "caddy" in low_val:
                feats.add("hdr_srv:caddy")
            if "iis" in low_val:
                feats.add("hdr_srv:iis")
            if "envoy" in low_val:
                feats.add("hdr_srv:envoy")
            if "cloudfront" in low_val:
                feats.add("hdr_srv:cloudfront")
            if "workerman" in low_val:
                feats.add("hdr_srv:workerman")
            if "swoole" in low_val:
                feats.add("hdr_srv:swoole")
            if any(tok in low_val for tok in ("tomcat", "jetty", "undertow", "coyote")):
                feats.add("hdr_srv:java_servlet")
            if any(tok in low_val for tok in ("uvicorn", "gunicorn", "werkzeug")):
                feats.add("hdr_srv:python_wsgi")
        elif hname == "x-powered-by":
            if "thinkphp" in low_val:
                feats.add("hdr_xpb:thinkphp")
            if "php" in low_val:
                feats.add("hdr_xpb:php")
            if "laravel" in low_val:
                feats.add("hdr_xpb:laravel")
            if "express" in low_val:
                feats.add("hdr_xpb:express")
            if "next" in low_val:
                feats.add("hdr_xpb:nextjs")
            if "asp" in low_val:
                feats.add("hdr_xpb:aspnet")
            if "workerman" in low_val:
                feats.add("hdr_xpb:workerman")
            if "swoole" in low_val:
                feats.add("hdr_xpb:swoole")
            if "spring" in low_val or "servlet" in low_val:
                feats.add("hdr_xpb:spring")
        elif hname == "cf-ray":
            feats.add("hdr_has:cf-ray")
        elif hname == "x-amz-cf-id":
            feats.add("hdr_has:x-amz-cf-id")
        elif hname == "x-envoy-upstream-service-time":
            feats.add("hdr_has:x-envoy")
        elif hname in ("x-nextjs-cache", "x-vercel-id"):
            feats.add("hdr_has:x-nextjs")
        elif hname == "x-inertia":
            feats.add("hdr_has:x-inertia")
        elif hname in ("x-xsrf-token", "x-csrf-token"):
            feats.add("hdr_has:x-xsrf-token")
        elif hname == "x-think-trace":
            feats.add("hdr_has:x-think-trace")
        elif hname == "x-captcha-uuid":
            feats.add("hdr_has:x-captcha-uuid")
        elif hname == "x-admin-auth":
            feats.add("hdr_has:x-admin-auth")
        elif hname in ("x-panel-ver", "x-bt-panel"):
            feats.add("hdr_has:x-panel-ver")
        elif hname in ("x-pay-sign", "x-merchant-sign"):
            feats.add("hdr_has:x-pay-sign")
        elif hname in ("x-gateway-trace", "x-mch-trace"):
            feats.add("hdr_has:x-gateway-trace")
        elif hname in ("x-kefu-node", "x-chat-session"):
            feats.add("hdr_has:x-kefu-node")
        elif hname == "www-authenticate":
            if "bearer" in low_val:
                feats.add("hdr_auth:bearer")
            if "basic" in low_val:
                feats.add("hdr_auth:basic")
            if "realm=" in low_val:
                feats.add("hdr_auth:realm")
        elif hname == "content-type":
            content_type_low = low_val
            if "application/problem+json" in low_val:
                feats.add("hdr_ct:problem_json")
            elif "application/graphql" in low_val:
                feats.add("hdr_ct:graphql")
            elif "json" in low_val:
                feats.add("hdr_ct:json")
            elif "html" in low_val:
                feats.add("hdr_ct:html")
            elif "text/plain" in low_val:
                feats.add("hdr_ct:plain")
        elif hname == "access-control-expose-headers":
            if "captcha" in low_val:
                feats.add("hdr_cors:captcha")
            if "pay-sign" in low_val or "mch-sign" in low_val:
                feats.add("hdr_cors:pay_sign")
            if "kefu" in low_val or "visitor" in low_val:
                feats.add("hdr_cors:kefu")
        elif hname == "location":
            if hval:
                feats.add("hdr_has:location")
        elif hname == "set-cookie":
            if set_cookie_count < MAX_SET_COOKIE_HEADERS:
                set_cookie_count += 1
                _emit_cookie_features(_extract_cookie_name(hval), feats)

    for left, right in zip(canonical_seq, canonical_seq[1:]):
        feats.add(f"hseq:{left}>{right}")

    extra_cookies = record.get("set_cookie")
    if isinstance(extra_cookies, str):
        if set_cookie_count < MAX_SET_COOKIE_HEADERS:
            _emit_cookie_features(_extract_cookie_name(extra_cookies), feats)
    elif isinstance(extra_cookies, Sequence) and not isinstance(
        extra_cookies, (bytes, bytearray)
    ):
        for item in islice(extra_cookies, MAX_SET_COOKIE_HEADERS - set_cookie_count):
            if set_cookie_count >= MAX_SET_COOKIE_HEADERS:
                break
            if isinstance(item, str):
                set_cookie_count += 1
                _emit_cookie_features(_extract_cookie_name(item), feats)

    raw_body = record.get("body")
    if raw_body is None:
        raw_body = record.get("body_text")
    raw_body_over_json_bytes = False
    if isinstance(raw_body, (bytes, bytearray)):
        if len(raw_body) > MAX_JSON_BYTES:
            raw_body_over_json_bytes = True
            raw_body = raw_body[:MAX_BODY_CHARS].decode("utf-8", errors="replace")
        else:
            raw_body = raw_body.decode("utf-8", errors="replace")
    if isinstance(raw_body, str) and raw_body:
        probe_stripped = raw_body[:MAX_BODY_CHARS].lstrip()
        is_json_body = (
            "json" in content_type_low
            or probe_stripped.startswith("{")
            or probe_stripped.startswith("[")
        )
        if is_json_body:
            if not raw_body_over_json_bytes and len(raw_body) <= MAX_JSON_BYTES:
                _extract_json_features(raw_body, feats)
        else:
            clipped = raw_body[:_MAX_HTML_PREFIX]
            stripped = clipped.lstrip()
            if (
                "html" in content_type_low
                or stripped.startswith("<")
                or "<html" in stripped[:512].lower()
                or "<!doctype" in stripped[:512].lower()
                or "<title" in stripped[:1024].lower()
            ):
                _extract_html_features(clipped, feats)

    sorted_feats = sorted(feats)
    if len(sorted_feats) > MAX_ACTIVE_FEATURES:
        sorted_feats = sorted_feats[:MAX_ACTIVE_FEATURES]
    return tuple(sorted_feats)


@dataclass(frozen=True)
class PanelPaymentModel:
    """Verified immutable int64 linear classifier for offline HTTP response fingerprinting."""

    schema_version: str
    self_sha256: str
    scale_int64: int
    max_active_features: int
    classes: tuple[str, ...]
    bias_int64: tuple[int, int, int, int]
    class_threshold_int64: dict[str, int]
    margin_int64: dict[str, int]
    feature_vocab: frozenset[str]
    feature_weights: dict[str, tuple[int, int, int, int]]
    policy: dict[str, Any]
    metadata: dict[str, Any]

    def _enforce_runtime_policy(self) -> tuple[str, str, int, bool, int]:
        dk = self.policy.get("decision_kind")
        cs = self.policy.get("candidate_strength")
        tier = self.policy.get("exposure_max_tier")
        promote = self.policy.get("can_promote_closure")
        net = self.policy.get("network_requests_made")
        url_used = self.policy.get("url_path_features_used")
        if (
            not isinstance(dk, str)
            or dk != DECISION_KIND
            or not isinstance(cs, str)
            or cs != CANDIDATE_STRENGTH
            or isinstance(tier, bool)
            or not isinstance(tier, int)
            or tier < 1
            or tier > WEAK_CANDIDATE_TIER
            or promote is not False
            or isinstance(net, bool)
            or not isinstance(net, int)
            or net != 0
            or url_used is not False
        ):
            raise RuntimeError(
                "runtime model policy violates weak-candidate exposure contract"
            )
        return dk, cs, tier, promote, net

    def score_features(self, features: Sequence[str]) -> dict[str, Any]:
        """Exact int64 fixed-point scoring over extracted response features."""
        dk, cs, tier, promote, net = self._enforce_runtime_policy()
        unique_known = sorted({fid for fid in features if fid in self.feature_weights})
        active = unique_known[: self.max_active_features]

        s0, s1, s2, s3 = self.bias_int64
        for fid in active:
            w0, w1, w2, w3 = self.feature_weights[fid]
            s0 += w0
            s1 += w1
            s2 += w2
            s3 += w3
            if (
                s0 < INT64_MIN
                or s0 > INT64_MAX
                or s1 < INT64_MIN
                or s1 > INT64_MAX
                or s2 < INT64_MIN
                or s2 > INT64_MAX
                or s3 < INT64_MIN
                or s3 > INT64_MAX
            ):
                raise OverflowError("int64 score overflow during inference")

        scores_tuple = (s0, s1, s2, s3)
        scores_map = {
            CLASSES[0]: s0,
            CLASSES[1]: s1,
            CLASSES[2]: s2,
            CLASSES[3]: s3,
        }

        best_pos_idx = 1
        best_pos_score = scores_tuple[1]
        for idx in (2, 3):
            if scores_tuple[idx] > best_pos_score:
                best_pos_idx = idx
                best_pos_score = scores_tuple[idx]

        best_pos_label = CLASSES[best_pos_idx]
        margin_over_benign = best_pos_score - s0
        if margin_over_benign < INT64_MIN or margin_over_benign > INT64_MAX:
            raise OverflowError("int64 margin overflow during inference")

        if (
            best_pos_score >= self.class_threshold_int64[best_pos_label]
            and margin_over_benign >= self.margin_int64[best_pos_label]
        ):
            predicted_label = best_pos_label
            predicted_idx = best_pos_idx
        else:
            predicted_label = BENIGN_LABEL
            predicted_idx = 0

        is_candidate = predicted_label != BENIGN_LABEL

        contribs: list[tuple[int, str]] = []
        if is_candidate:
            for fid in active:
                w = self.feature_weights[fid]
                delta = w[predicted_idx] - w[0]
                if delta > 0:
                    contribs.append((delta, fid))
        else:
            for fid in active:
                w = self.feature_weights[fid]
                if w[0] > 0:
                    contribs.append((w[0], fid))
        contribs.sort(key=lambda item: (-item[0], item[1]))
        matched_signals = [fid for _delta, fid in contribs[:MAX_MATCHED_SIGNALS]]

        return {
            "decision_kind": dk,
            "candidate_strength": cs,
            "exposure_tier": tier,
            "can_promote_closure": promote,
            "network_requests_made": net,
            "url_path_features_used": False,
            "review_only": True,
            "predicted_label": predicted_label,
            "is_candidate": is_candidate,
            "scores_int64": scores_map,
            "margin_over_benign_int64": margin_over_benign,
            "matched_signals": matched_signals,
            "review_note": _REVIEW_NOTES[predicted_label],
            "model_sha256": self.self_sha256,
        }

    def classify_response(self, record: Mapping[str, Any]) -> dict[str, Any]:
        """Classify a single offline HTTP response record without inspecting request URLs."""
        features = extract_response_features(record)
        return self.score_features(features)

    def classify_har_payload(
        self,
        har_obj_or_str: Mapping[str, Any] | str | bytes,
        *,
        max_entries: int = MAX_HAR_ENTRIES,
    ) -> dict[str, Any]:
        """Classify responses from an offline HAR export with strict bounds and zero network I/O."""
        return classify_har_payload(har_obj_or_str, self, max_entries=max_entries)


def load_model_bytes(raw_bytes: bytes) -> PanelPaymentModel:
    """Strictly parse and integrity-verify raw canonical NFC UTF-8 RD10 model bytes."""
    try:
        raw_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("model file is not valid UTF-8") from exc

    if not unicodedata.is_normalized("NFC", raw_text):
        raise ValueError("model JSON is not NFC-normalized")

    data = json.loads(
        raw_text,
        parse_constant=_reject_nonfinite,
        parse_float=_parse_finite_float,
        object_pairs_hook=_reject_duplicate_json_keys,
    )
    _assert_decoded_nfc(data)
    if not isinstance(data, dict):
        raise ValueError("model payload must be a JSON object")

    if data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"unsupported schema_version: expected {SCHEMA_VERSION}")

    provided_sha = data.get("self_sha256")
    if not isinstance(provided_sha, str) or not _HEX64_RE.match(provided_sha):
        raise ValueError("missing or malformed self_sha256")
    expected_sha = compute_model_self_sha256(data)
    if not hmac.compare_digest(expected_sha, provided_sha):
        raise ValueError("self_sha256 integrity verification failed")

    raw_classes = data.get("classes")
    if raw_classes != list(CLASSES):
        raise ValueError("model classes do not match canonical class contract")

    scale_int64 = _validate_int64(data.get("scale_int64"), "scale_int64")
    if scale_int64 <= 0:
        raise ValueError("scale_int64 must be positive")

    max_active = _validate_int64(data.get("max_active_features"), "max_active_features")
    if max_active < 1 or max_active > MAX_ACTIVE_FEATURES:
        raise ValueError(f"max_active_features must be in [1, {MAX_ACTIVE_FEATURES}]")

    policy = data.get("policy")
    if not isinstance(policy, dict):
        raise ValueError("missing policy block")
    if policy.get("decision_kind") != DECISION_KIND:
        raise ValueError("policy.decision_kind must be heuristic_candidate")
    if policy.get("candidate_strength") != CANDIDATE_STRENGTH:
        raise ValueError("policy.candidate_strength must be weak_candidate")
    exp_tier = policy.get("exposure_max_tier")
    if (
        isinstance(exp_tier, bool)
        or not isinstance(exp_tier, int)
        or exp_tier < 1
        or exp_tier > WEAK_CANDIDATE_TIER
    ):
        raise ValueError(f"policy.exposure_max_tier must be int in [1, {WEAK_CANDIDATE_TIER}]")
    if policy.get("can_promote_closure") is not False:
        raise ValueError("policy.can_promote_closure must be False")
    net_reqs = policy.get("network_requests_made")
    if isinstance(net_reqs, bool) or not isinstance(net_reqs, int) or net_reqs != 0:
        raise ValueError("policy.network_requests_made must be 0")
    if policy.get("url_path_features_used") is not False:
        raise ValueError("policy.url_path_features_used must be False")

    raw_bias = data.get("bias_int64")
    if not isinstance(raw_bias, dict) or set(raw_bias.keys()) != set(CLASSES):
        raise ValueError("bias_int64 must cover exact class list")
    bias_tuple = (
        _validate_int64(raw_bias[CLASSES[0]], "bias_int64[0]"),
        _validate_int64(raw_bias[CLASSES[1]], "bias_int64[1]"),
        _validate_int64(raw_bias[CLASSES[2]], "bias_int64[2]"),
        _validate_int64(raw_bias[CLASSES[3]], "bias_int64[3]"),
    )

    raw_thresh = data.get("class_threshold_int64")
    if not isinstance(raw_thresh, dict) or set(raw_thresh.keys()) != set(POSITIVE_CLASSES):
        raise ValueError("class_threshold_int64 must cover exact positive classes")
    thresholds = {
        cls: _validate_int64(raw_thresh[cls], f"class_threshold_int64[{cls}]")
        for cls in POSITIVE_CLASSES
    }

    raw_margin = data.get("margin_int64")
    if not isinstance(raw_margin, dict) or set(raw_margin.keys()) != set(POSITIVE_CLASSES):
        raise ValueError("margin_int64 must cover exact positive classes")
    margins: dict[str, int] = {}
    for cls in POSITIVE_CLASSES:
        mval = _validate_int64(raw_margin[cls], f"margin_int64[{cls}]")
        if mval < 0:
            raise ValueError(f"margin_int64[{cls}] must be non-negative")
        margins[cls] = mval

    raw_vocab = data.get("feature_vocab")
    if not isinstance(raw_vocab, list) or not raw_vocab:
        raise ValueError("feature_vocab must be a non-empty list")
    vocab_set: set[str] = set()
    for fid in raw_vocab:
        if not isinstance(fid, str) or not fid:
            raise ValueError("feature_vocab entries must be non-empty strings")
        if fid in vocab_set:
            raise ValueError("feature_vocab contains duplicate entries")
        vocab_set.add(fid)

    raw_weights = data.get("weights_int64")
    if not isinstance(raw_weights, dict) or set(raw_weights.keys()) != set(CLASSES):
        raise ValueError("weights_int64 must cover exact class list")

    per_class_weights: dict[str, dict[str, int]] = {}
    for cls in CLASSES:
        cmap = raw_weights[cls]
        if not isinstance(cmap, dict):
            raise ValueError(f"weights_int64[{cls}] must be a dict")
        validated_map: dict[str, int] = {}
        for fid, wval in cmap.items():
            if fid not in vocab_set:
                raise ValueError(f"weight feature {fid!r} not in feature_vocab")
            validated_map[fid] = _validate_int64(wval, f"weights_int64[{cls}][{fid}]")
        per_class_weights[cls] = validated_map

    feature_weights: dict[str, tuple[int, int, int, int]] = {}
    for fid in sorted(vocab_set):
        w0 = per_class_weights[CLASSES[0]].get(fid, 0)
        w1 = per_class_weights[CLASSES[1]].get(fid, 0)
        w2 = per_class_weights[CLASSES[2]].get(fid, 0)
        w3 = per_class_weights[CLASSES[3]].get(fid, 0)
        if w0 or w1 or w2 or w3:
            feature_weights[fid] = (w0, w1, w2, w3)

    metadata = data.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}

    return PanelPaymentModel(
        schema_version=SCHEMA_VERSION,
        self_sha256=provided_sha,
        scale_int64=scale_int64,
        max_active_features=max_active,
        classes=CLASSES,
        bias_int64=bias_tuple,
        class_threshold_int64=thresholds,
        margin_int64=margins,
        feature_vocab=frozenset(vocab_set),
        feature_weights=feature_weights,
        policy=dict(policy),
        metadata=dict(metadata),
    )


def load_model(path: str | Path) -> PanelPaymentModel:
    """Load and cryptographically verify a canonical NFC UTF-8 RD10 model artifact."""
    return load_model_bytes(Path(path).read_bytes())


_MODEL_LOCK = threading.Lock()
_DEFAULT_MODEL: PanelPaymentModel | None = None
_DEFAULT_LOAD_ATTEMPTED = False


def _read_packaged_rule_bytes() -> bytes:
    """Read bundled RD10 JSON bytes via importlib.resources with source-tree fallback."""
    try:
        pkg_rule = resources.files("fxapk").joinpath("rules", RULES_FILENAME)
        if pkg_rule.is_file():
            return pkg_rule.read_bytes()
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        logger.debug("RD10 package resource lookup fell back to local rules path")
    fallback = Path(__file__).resolve().parent.parent.joinpath("rules", RULES_FILENAME)
    return fallback.read_bytes()


def load_default_model() -> PanelPaymentModel | None:
    """Load and cache the bundled RD10 model; return None gracefully if absent/invalid."""
    global _DEFAULT_MODEL, _DEFAULT_LOAD_ATTEMPTED
    with _MODEL_LOCK:
        if not _DEFAULT_LOAD_ATTEMPTED:
            _DEFAULT_LOAD_ATTEMPTED = True
            try:
                _DEFAULT_MODEL = load_model_bytes(_read_packaged_rule_bytes())
            except (OSError, ValueError) as exc:
                logger.warning(
                    "RD10 离线响应指纹规则不可用，跳过弱候选分类（%s）",
                    type(exc).__name__,
                )
                _DEFAULT_MODEL = None
        return _DEFAULT_MODEL


def reset_default_model_cache() -> None:
    """Reset the cached default RD10 model (intended for unit tests)."""
    global _DEFAULT_MODEL, _DEFAULT_LOAD_ATTEMPTED
    with _MODEL_LOCK:
        _DEFAULT_MODEL = None
        _DEFAULT_LOAD_ATTEMPTED = False


def classify_response(record: Mapping[str, Any], model: PanelPaymentModel) -> dict[str, Any]:
    """Module-level convenience wrapper around PanelPaymentModel.classify_response."""
    return model.classify_response(record)


def classify_archived_response(
    record: Mapping[str, Any],
    *,
    model: PanelPaymentModel | None = None,
) -> dict[str, Any] | None:
    """Classify an existing archived response record offline; returns None if rules absent."""
    active = model if model is not None else load_default_model()
    if active is None:
        return None
    return active.classify_response(record)


def classify_har_payload(
    har_obj_or_str: Mapping[str, Any] | str | bytes,
    model: PanelPaymentModel,
    *,
    max_entries: int = MAX_HAR_ENTRIES,
) -> dict[str, Any]:
    """Consume a standard HAR JSON payload offline and classify each response entry.

    Strictly rejects non-finite JSON constants (NaN/Infinity), enforces entry and body byte
    budgets, ignores request URL paths during classification, omits raw header/body values
    and hosts/paths from outputs, and makes zero network calls.
    """
    if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
        raise ValueError("max_entries must be a positive integer")
    entry_cap = min(max_entries, MAX_HAR_ENTRIES)
    dk, cs, tier, promote, net = model._enforce_runtime_policy()

    if isinstance(har_obj_or_str, (bytes, bytearray)):
        if len(har_obj_or_str) > MAX_HAR_RAW_BYTES:
            raise ValueError("HAR payload exceeds MAX_HAR_RAW_BYTES")
        try:
            raw_text = har_obj_or_str.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("HAR payload is not valid UTF-8") from exc
        if not unicodedata.is_normalized("NFC", raw_text):
            raise ValueError("HAR JSON is not NFC-normalized")
        payload = json.loads(
            raw_text.lstrip("\ufeff"),
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
        _validate_har_object(payload)
    elif isinstance(har_obj_or_str, str):
        if len(har_obj_or_str) > MAX_HAR_RAW_BYTES:
            raise ValueError("HAR payload exceeds MAX_HAR_RAW_BYTES")
        if len(har_obj_or_str.encode("utf-8", errors="surrogatepass")) > MAX_HAR_RAW_BYTES:
            raise ValueError("HAR payload exceeds MAX_HAR_RAW_BYTES")
        if not unicodedata.is_normalized("NFC", har_obj_or_str):
            raise ValueError("HAR JSON is not NFC-normalized")
        payload = json.loads(
            har_obj_or_str.lstrip("\ufeff"),
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
        _validate_har_object(payload)
    elif isinstance(har_obj_or_str, Mapping):
        _validate_har_object(har_obj_or_str)
        payload = har_obj_or_str
    else:
        raise TypeError("har_obj_or_str must be a Mapping, str, or bytes")

    if not isinstance(payload, Mapping):
        raise ValueError("HAR payload root must be a JSON object")
    log = payload.get("log")
    if not isinstance(log, Mapping):
        raise ValueError("HAR payload missing log object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR payload missing log.entries list")

    gaps: dict[str, int] = {}

    def _gap(code: str) -> None:
        gaps[code] = gaps.get(code, 0) + 1

    out_entries: list[dict[str, Any]] = []
    examined = 0
    total_body_bytes = 0
    truncated = False

    for index, entry in enumerate(entries):
        if examined >= entry_cap:
            truncated = True
            _gap("entry_budget_exceeded")
            break
        examined += 1
        if not isinstance(entry, Mapping):
            _gap("invalid_entry")
            continue
        response = entry.get("response")
        if not isinstance(response, Mapping):
            _gap("missing_response")
            continue

        status_raw = response.get("status")
        status_code = (
            status_raw
            if isinstance(status_raw, int)
            and not isinstance(status_raw, bool)
            and 100 <= status_raw <= 599
            else None
        )
        headers = response.get("headers") or []
        content = response.get("content")
        body_text = ""
        body_state = "absent"

        if isinstance(content, Mapping):
            raw_text = content.get("text")
            if isinstance(raw_text, str):
                if len(raw_text) > MAX_BODY_CHARS * 2:
                    body_state = "over_limit"
                    _gap("body_budget_exceeded")
                else:
                    encoding = content.get("encoding")
                    try:
                        if encoding in (None, ""):
                            raw_bytes = raw_text.encode("utf-8")
                        elif encoding == "base64":
                            raw_bytes = base64.b64decode(raw_text, validate=True)
                        else:
                            raise ValueError("unsupported_encoding")
                        if (
                            len(raw_bytes) > MAX_BODY_CHARS
                            or total_body_bytes + len(raw_bytes) > MAX_HAR_TOTAL_BODY_BYTES
                        ):
                            body_state = "over_limit"
                            _gap("body_budget_exceeded")
                        elif b"\x00" in raw_bytes[:4096]:
                            body_state = "binary_skipped"
                            _gap("binary_body_skipped")
                        else:
                            total_body_bytes += len(raw_bytes)
                            body_text = raw_bytes.decode("utf-8", errors="replace")
                            body_state = "captured"
                    except (ValueError, UnicodeError, binascii.Error):
                        body_state = "decode_error"
                        _gap("body_decode_error")

        resp_record: dict[str, Any] = {
            "status_code": status_code,
            "headers": headers,
            "body": body_text,
        }
        verdict = model.classify_response(resp_record)
        out_entries.append(
            {
                "entry_index": index,
                "status_code": status_code,
                "body_state": body_state,
                **verdict,
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "decision_kind": dk,
        "candidate_strength": cs,
        "exposure_tier": tier,
        "can_promote_closure": promote,
        "network_requests_made": net,
        "url_path_features_used": False,
        "review_only": True,
        "examined_entries": examined,
        "classified_entries": len(out_entries),
        "candidate_count": sum(1 for item in out_entries if item["is_candidate"]),
        "truncated": truncated,
        "gaps": dict(sorted(gaps.items())),
        "entries": out_entries,
    }


__all__ = [
    "BENIGN_LABEL",
    "CANDIDATE_STRENGTH",
    "CLASSES",
    "DECISION_KIND",
    "GENERIC_AUX_FEATURES",
    "GENERIC_SERVER_BANNERS",
    "GENERIC_STANDARD_HEADERS",
    "GENERIC_STATUS_FEATURES",
    "INT64_MAX",
    "INT64_MIN",
    "MAX_ACTIVE_FEATURES",
    "MAX_ARCHIVED_RESPONSE_RECORDS",
    "MAX_BODY_CHARS",
    "MAX_HAR_ENTRIES",
    "MAX_HAR_RAW_BYTES",
    "MAX_HEADERS",
    "MAX_JSON_BYTES",
    "POSITIVE_CLASSES",
    "RULES_FILENAME",
    "SCHEMA_VERSION",
    "WEAK_CANDIDATE_TIER",
    "WEIGHT_SCALE",
    "PanelPaymentModel",
    "canonical_json_bytes",
    "classify_archived_response",
    "classify_har_payload",
    "classify_response",
    "compute_model_self_sha256",
    "extract_response_features",
    "load_default_model",
    "load_model",
    "load_model_bytes",
    "reset_default_model_cache",
]

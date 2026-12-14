"""Isolated offline reader entry point for Hermes bytecode string tables."""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import os
import re
import stat
import struct
import sys
import unicodedata
import zipfile
import zlib
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

from .hbc import DELTA_MAGIC, HbcError, MAGIC, extract_strings, extract_strings_with_version

MAX_INPUT_BYTES = 64 << 20
MAX_APK_BYTES = 256 << 20
MAX_APK_MEMBERS = 100_000
MAX_APK_METADATA_BYTES = 16 << 20
MAX_HBC_MEMBERS = 4
MAX_HBC_MEMBER_BYTES = 64 << 20
MAX_HBC_TOTAL_BYTES = 64 << 20
_READ_CHUNK_BYTES = 1 << 20
MAX_ENDPOINT_CANDIDATES = 512
MAX_URL_CANDIDATES = 256
MAX_URL_LENGTH = 512
MAX_FEATURE_CANDIDATES = 64
_MAX_FEATURE_ACCUM = 1024
MAX_FEATURE_LENGTH = 64
MAX_COVERAGE_GAPS = 32

_RN_DEFAULT_BUNDLE = "assets/index.android.bundle"
_STANDALONE_MEMBER = "standalone.hbc"
_ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")

_GAP_CODE_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_URL_CANDIDATE_RE = re.compile(r"(?i)(?<![A-Za-z0-9+_.-])https?://[^\s\"'<>`{}|\\^]+")
_RICH_URL_CANDIDATE_RE = re.compile(r"(?i)(?<![A-Za-z0-9+_.-])(?:https?|wss?)://[^\s\"'`\\^]+")
_TRAILING_PUNCT = ".,;:!?)"
_RICH_TRAILING_PUNCT = ".,;:!?)]}'\""
_AUTHORITY_CONT_CHARS = frozenset("._~-/@:!$&()*+=%")
_DECODED_SUBSEG_SPLIT_RE = re.compile(r"[/?;&#,]+")
_RAW_SUBSEG_SPLIT_RE = re.compile(r"[;&#,]+")
_STRUCTURAL_TEMPLATE_RE = re.compile(r"(?:\$\{|\{\{|\}\}|[{}<>]|\[object\b)", re.IGNORECASE)
_PRINTF_PLACEHOLDER_RE = re.compile(
    r"%(?:\d+\$)?(?:[-+# 0]*\d*(?:\.\d+)?(?:hh?|ll?|z)?[sdiuoxXfFeEgGaAcp@])"
)
_HEX_BYTE_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_CREDENTIAL_KEY_RE = re.compile(
    r"(?i)^(?:access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|apikey|"
    r"auth(?:orization)?|bearer|token|secret|password|passwd|pwd|session(?:[_-]?id)?|"
    r"sid|jwt|sig(?:nature)?|credential|key)="
)
_CREDENTIAL_PATH_PREFIXES = frozenset({
    "token", "tokens", "access_token", "access-token", "refresh_token", "refresh-token",
    "id_token", "id-token", "auth", "secret", "secrets", "apikey", "api-key", "api_key",
    "key", "keys", "bearer", "session", "session_id", "session-id", "jwt", "password",
    "reset-password", "verify-token",
})
_JWT_SEGMENT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}$")
_LONG_HEX_SEGMENT_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_LONG_OPAQUE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_=-]{32,}$")
_DIGIT_RUN_RE = re.compile(r"\d{7,}")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_CN_ALLOWED_RE = re.compile(r"^[\u4e00-\u9fffA-Za-z0-9 _\-:：，。、()（）/·]+$")
_FORBIDDEN_FEATURE_CHARS = frozenset('<>{}[]"\';=\\|`@\r\n\t')
_DISALLOWED_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})

_BOILERPLATE_HOSTS = frozenset({
    "w3.org",
    "schemas.android.com",
    "reactnative.dev",
    "facebook.github.io",
    "reactjs.org",  # leak-scan: allow Hermes worker 过滤 React 官网样板域
    "react.dev",
    "fb.me",  # leak-scan: allow Hermes worker 过滤 Meta 短链样板域
    "github.com",
    "githubusercontent.com",
    "npmjs.org",  # leak-scan: allow Hermes worker 过滤 npm 包注册表样板域
    "developer.mozilla.org",  # leak-scan: allow Hermes worker 过滤 MDN 文档样板域
    "developer.android.com",
    "xmlpull.org",  # leak-scan: allow Hermes worker 过滤 XMLPull 命名空间样板域
    "ns.adobe.com",  # leak-scan: allow Hermes worker 过滤 Adobe XMP 命名空间样板域
    "apache.org",
    "ietf.org",
    "iana.org",
    "expo.dev",
    "metro.dev",
    "hermesengine.dev",
    "localhost",
    "home.arpa",
    "127.0.0.1",
    "0.0.0.0",
    "10.0.2.2",
    "::1",
})

_RN_FEATURE_TOKENS = frozenset({
    "AccessibilityService",
    "Agora",
    "Alipay",
    "BackgroundTimer",
    "Biometrics",
    "Bugly",
    "CallLogs",
    "CameraRoll",
    "CodePush",
    "Contacts",
    "EncryptedStorage",
    "FirebaseMessaging",
    "Geolocation",
    "InAppBrowser",
    "JMessage",
    "JPush",
    "Keychain",
    "MMKV",
    "MediaProjection",
    "Mqtt",
    "OpenInstall",
    "PermissionsAndroid",
    "PushNotification",
    "RNCClipboard",
    "RNCWebView",
    "RNDeviceInfo",
    "RNFSManager",
    "RNPermissions",
    "RongCloud",
    "SQLite",
    "SendSMS",
    "ShareInstall",
    "SignalR",
    "SmsAndroid",
    "SocketIO",
    "TRTC",
    "TronWeb",
    "Umeng",
    "WalletConnect",
    "WeChat",
    "Web3",
    "WebRTC",
    "Zego",
})

_CN_BUSINESS_ROOTS = (
    "充值",
    "提现",
    "钱包",
    "余额",
    "转账",
    "银行卡",
    "绑卡",
    "支付宝",
    "微信支付",
    "收款",
    "付款",
    "订单",
    "交易",
    "理财",
    "投资",
    "收益",
    "借款",
    "贷款",
    "额度",
    "授信",
    "放款",
    "还款",
    "客服",
    "邀请码",
    "推荐码",
    "代理",
    "返佣",
    "佣金",
    "实名认证",
    "身份证",
    "验证码",
    "登录",
    "注册",
    "资产",
    "合约",
    "行情",
    "期货",
    "股票",
    "矿机",
    "算力",
    "刷单",
    "任务",
    "抢单",
    "做单",
    "派单",
    "彩票",
    "下注",
    "开奖",
    "聊天",
    "群聊",
    "通讯录",
    "短信",
    "剪贴板",
    "无障碍",
    "远程",
    "投屏",
    "屏幕共享",
    "录屏",
    "保证金",
    "手续费",
    "冻结",
    "解冻",
    "通道",
    "节点",
    "线路",
    "加速器",
    "会员",
    "红包",
    "商城",
    "结算",
)

_CN_NOISE_SUBSTRINGS = (
    "星期",
    "标准时间",
    "夏令时",
    "公元",
    "润月",
    "闰月",
    "时区",
)


class _InputError(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def _sanitize_gap_code(reason: str, default: str) -> str:
    if isinstance(reason, str) and _GAP_CODE_RE.fullmatch(reason) is not None:
        return reason
    return default


def _fail_payload(reason: str) -> dict[str, Any]:
    return {
        "status": "failed",
        "coverage_gap": _sanitize_gap_code(reason, "worker_failed"),
        "endpoint_candidates": [],
    }


def _append_gap(gaps: list[str], code: str) -> None:
    clean = _sanitize_gap_code(code, "worker_failed")
    if clean not in gaps and len(gaps) < MAX_COVERAGE_GAPS:
        gaps.append(clean)


def _fail_rich_payload(
    reason: str,
    *,
    coverage_gaps: list[str] | None = None,
    member_count: int = 0,
    member_results: list[dict[str, Any]] | None = None,
    skipped_members: list[str] | None = None,
) -> dict[str, Any]:
    clean_reason = _sanitize_gap_code(reason, "worker_failed")
    gaps: list[str] = []
    for item in coverage_gaps or [clean_reason]:
        _append_gap(gaps, item)
    if clean_reason not in gaps:
        gaps = [clean_reason, *gaps][:MAX_COVERAGE_GAPS]
    return {
        "status": "failed",
        "coverage_gap": gaps[0] if gaps else clean_reason,
        "coverage_gaps": gaps,
        "bytecode_versions": [],
        "member_count": max(0, member_count),
        "inspected_members": [],
        "member_results": (member_results or [])[:MAX_HBC_MEMBERS],
        "skipped_members": (skipped_members or [])[:MAX_HBC_MEMBERS],
        "endpoint_candidates": [],
        "host_candidates": [],
        "url_candidates": [],
        "feature_candidates": [],
    }


def _is_unc_path(path: str) -> bool:
    return path.startswith(("\\\\", "//"))


def _is_reparse_point(st: os.stat_result) -> bool:
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(getattr(st, "st_file_attributes", 0) & reparse_attr)


def _read_regular_file(path: str, max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    if not path or "\x00" in path:
        raise _InputError("invalid_arguments")
    if _is_unc_path(path):
        raise _InputError("input_unc_rejected")

    try:
        st = os.lstat(path)
    except OSError as exc:
        raise _InputError("input_read_error") from exc

    if stat.S_ISLNK(st.st_mode) or _is_reparse_point(st) or not stat.S_ISREG(st.st_mode):
        raise _InputError("input_not_regular")
    if st.st_size > max_bytes:
        raise _InputError("input_too_large")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise _InputError("input_read_error") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise _InputError("input_not_regular")
        if st.st_ino and fst.st_ino and not os.path.samestat(st, fst):
            raise _InputError("input_not_regular")
        if fst.st_size > max_bytes:
            raise _InputError("input_too_large")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes - total + 1
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _InputError("input_too_large")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise _InputError("input_read_error") from exc
    finally:
        os.close(fd)


def _normalize_host(raw_host: str) -> str | None:
    if not raw_host:
        return None
    host = raw_host.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or len(host) > 253 or any(ch.isspace() for ch in host):
        return None
    if any(ch in host for ch in ("://", "/", "\\", "?", "#", "@", "%")):
        return None

    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return f"::ffff:{addr.ipv4_mapped}"
        return str(addr)
    except ValueError:
        pass

    if ":" in host or "." not in host:
        return None
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
        if len(host) > 253:
            return None

    labels = host.split(".")
    if not all(_HOST_LABEL_RE.fullmatch(label) is not None for label in labels):
        return None
    tld = labels[-1]
    if not ((tld.isalpha() and len(tld) >= 2) or (tld.startswith("xn--") and len(tld) > 4)):
        return None
    return host


def _is_boilerplate_host(host: str) -> bool:
    if host in _BOILERPLATE_HOSTS:
        return True
    return any(host.endswith("." + domain) for domain in _BOILERPLATE_HOSTS)


def _has_ambiguous_authority_continuation(text: str, raw_match: str, end: int) -> bool:
    """Return True if characters immediately following a URL match imply truncated authority/userinfo."""
    if end >= len(text):
        return False
    next_ch = text[end]
    if next_ch == "\t":
        after_tab = text[end:].lstrip("\t")
        tokens = after_tab.split(None, 1)
        if tokens:
            next_tok = tokens[0]
            if (
                not next_tok.lower().startswith(("http://", "https://", "ws://", "wss://"))
                and any(ch in next_tok for ch in (".", "@", "/", ":"))
            ):
                return True
        return False
    if next_ch in ("'", '"', "`"):
        rest_part = raw_match.split("://", 1)[1]
        if not any(sep in rest_part for sep in ("/", "?", "#")):
            after_q = text[end + 1 :]
            if after_q:
                if after_q[0].isalnum() or after_q[0] in _AUTHORITY_CONT_CHARS:
                    return True
                # Reject any userinfo continuation reaching '@' before hard delimiters.
                cont_end = len(after_q)
                for delim in (" ", "\t", "\r", "\n", '"', "`", "/", "?", "#", "://"):
                    pos = after_q.find(delim)
                    if pos != -1 and pos < cont_end:
                        cont_end = pos
                if "@" in after_q[:cont_end]:
                    return True
    return False


def _extract_endpoint_candidates(strings: tuple[str, ...]) -> tuple[list[str], bool]:
    seen: set[str] = set()
    hosts: list[str] = []
    for text in strings:
        if "://" not in text:
            continue
        for match in _URL_CANDIDATE_RE.finditer(text):
            raw_match = match.group(0)
            if _has_ambiguous_authority_continuation(text, raw_match, match.end()):
                continue
            candidate = raw_match.rstrip(_TRAILING_PUNCT)
            try:
                parsed = urlsplit(candidate)
            except ValueError:
                continue
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                continue
            if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
                continue
            try:
                _ = parsed.port
            except ValueError:
                continue
            if parsed.hostname is None:
                continue
            host = _normalize_host(parsed.hostname)
            if host is None or host in seen:
                continue
            if len(hosts) >= MAX_ENDPOINT_CANDIDATES:
                return hosts, True
            seen.add(host)
            hosts.append(host)
    return hosts, False


def _has_template_placeholder(value: str) -> bool:
    """Reject template expressions and printf placeholders while preserving valid %XX escapes."""
    if _STRUCTURAL_TEMPLATE_RE.search(value) is not None:
        return True
    idx = value.find("%")
    while idx != -1:
        hex_match = _HEX_BYTE_RE.match(value, idx)
        if hex_match is not None:
            byte_val = int(hex_match.group(1), 16)
            # Reject zero-padded printf forms like %02d / %04x (control bytes 0x00..0x1f),
            # while allowing valid RFC 3986 percent-encoded bytes (>= 0x20, e.g. %20, %D0, %F0).
            if byte_val >= 0x20:
                idx = value.find("%", idx + 3)
                continue
        if _PRINTF_PLACEHOLDER_RE.match(value, idx) is not None:
            return True
        idx = value.find("%", idx + 1)
    return False


def _decode_segment_bounded(segment: str, *, max_passes: int = 2) -> str:
    cur = segment
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _check_segment_credential(value: str, *, prev_segment: str) -> bool:
    if not value:
        return False
    if _CREDENTIAL_KEY_RE.match(value) is not None:
        return True
    if ":" in value and "@" in value:
        return True
    if _JWT_SEGMENT_RE.fullmatch(value) is not None:
        return True
    if _LONG_HEX_SEGMENT_RE.fullmatch(value) is not None:
        return True
    if _LONG_OPAQUE_SEGMENT_RE.fullmatch(value) is not None:
        has_lower = any("a" <= ch <= "z" for ch in value)
        has_upper = any("A" <= ch <= "Z" for ch in value)
        has_digit = any("0" <= ch <= "9" for ch in value)
        if (has_lower + has_upper + has_digit) >= 2:
            return True
    if prev_segment in _CREDENTIAL_PATH_PREFIXES:
        return True
    return False


def _segment_looks_credential(segment: str, *, prev_segment: str) -> bool:
    if not segment:
        return False
    if _check_segment_credential(segment, prev_segment=prev_segment):
        return True
    decoded = _decode_segment_bounded(segment)
    if decoded != segment and _check_segment_credential(decoded, prev_segment=prev_segment):
        return True
    for parts in (
        _RAW_SUBSEG_SPLIT_RE.split(segment),
        _DECODED_SUBSEG_SPLIT_RE.split(decoded),
    ):
        if len(parts) <= 1:
            continue
        sub_prev = prev_segment
        for tok in parts:
            if not tok:
                continue
            if _check_segment_credential(tok, prev_segment=sub_prev):
                return True
            sub_prev = tok.lower()
    return False


def _sanitize_url_path(path: str) -> str:
    if not path:
        return ""
    segments = path.split("/")
    out: list[str] = []
    prev = ""
    for seg in segments:
        decoded = _decode_segment_bounded(seg)
        parts = [p for p in _DECODED_SUBSEG_SPLIT_RE.split(decoded) if p]
        last_tok = parts[-1].lower() if parts else decoded.lower()
        if _segment_looks_credential(seg, prev_segment=prev):
            out.append("[redacted]")
            prev = last_tok if last_tok in _CREDENTIAL_PATH_PREFIXES else ""
        else:
            out.append(seg)
            prev = last_tok
    return "/".join(out)


def _strip_authority_trailing_punct(raw: str) -> str:
    """Strip trailing punctuation while preserving structural IPv6 closing brackets."""
    out = raw
    while out and out[-1] in _RICH_TRAILING_PUNCT:
        if out[-1] == "]" and out.startswith("[") and out.count("[") == out.count("]"):
            break
        out = out[:-1]
    return out


_OPEN_TO_CLOSE = {"(": ")", "[": "]", "<": ">", "{": "}"}
_CLOSE_TO_OPEN = {v: k for k, v in _OPEN_TO_CLOSE.items()}
_PROSE_SENTENCE_PUNCT = ".,;:!?"


def _peel_embedded_suffix(
    value: str,
    *,
    prefix: str,
    suffix: str,
    is_authority: bool,
) -> str:
    """Peel matched outer delimiters or unambiguous outer prose punctuation without mutating standalone paths."""
    if not value:
        return ""
    out = value
    # Collect immediately preceding outer openers (innermost first), e.g. "See (" -> [")"].
    expected_closers: list[str] = []
    idx = len(prefix) - 1
    while idx >= 0 and prefix[idx] in _OPEN_TO_CLOSE:
        expected_closers.append(_OPEN_TO_CLOSE[prefix[idx]])
        idx -= 1

    # If the URL is wrapped in matching quotes, the regex already stopped at the closing quote.
    quote_wrapped = (
        bool(prefix)
        and bool(suffix)
        and prefix[-1] in ("'", '"', "`")
        and suffix[0] == prefix[-1]
    )

    # 1) Peel outer sentence punctuation strictly outside a matched closing delimiter, then the closer(s).
    if expected_closers:
        probe = out.rstrip(_PROSE_SENTENCE_PUNCT)
        if probe != out and probe.endswith(expected_closers[0]):
            out = probe
        for closer in expected_closers:
            opener = _CLOSE_TO_OPEN[closer]
            if not out.endswith(closer):
                break
            if is_authority and closer == "]" and out.startswith("[") and out.count("[") == out.count("]"):
                break
            if out.count(closer) > out.count(opener):
                out = out[:-1]

    # 2) In clear prose context (not quote-wrapped), peel unambiguous trailing outer sentence punctuation
    #    or trailing unmatched closing delimiters.
    is_prose = (not quote_wrapped) and (
        (bool(prefix) and prefix[-1].isspace())
        or (bool(suffix) and suffix[0].isspace())
    )
    if is_authority and not quote_wrapped:
        out = _strip_authority_trailing_punct(out)
    elif is_prose:
        # Peel a single unambiguous outer sentence punctuation char when whitespace frames the embedded URL.
        if len(out) >= 2 and out[-1] in _PROSE_SENTENCE_PUNCT and out[-2] not in _PROSE_SENTENCE_PUNCT:
            out = out[:-1]
        while out and out[-1] in (")", "]", "}"):
            closer = out[-1]
            opener = _CLOSE_TO_OPEN[closer]
            if out.count(closer) > out.count(opener):
                out = out[:-1]
            else:
                break
    return out


def _sanitize_rich_url(
    raw_candidate: str,
    *,
    standalone: bool = True,
    prefix: str = "",
    suffix: str = "",
) -> tuple[str, str] | None:
    # Split authority and discard ?query/#fragment BEFORE running template/ASCII checks on
    # the retained scheme + authority + path, while still validating the full raw authority
    # so `${host}`, `api.example.中国`, or `user:pass@real.test` never fabricate prefixes.
    if not raw_candidate or len(raw_candidate) > MAX_URL_LENGTH * 4 or "://" not in raw_candidate:
        return None
    scheme_raw, rest = raw_candidate.split("://", 1)
    scheme = scheme_raw.lower()
    if scheme not in ("http", "https", "ws", "wss") or not rest:
        return None

    sep_positions = [pos for sep in ("/", "?", "#") if (pos := rest.find(sep)) != -1]
    if sep_positions:
        auth_end = min(sep_positions)
        auth_raw = rest[:auth_end]
        tail_raw = rest[auth_end:]
        qf_positions = [pos for sep in ("?", "#") if (pos := tail_raw.find(sep)) != -1]
        if qf_positions:
            path_raw = tail_raw[: min(qf_positions)]
            has_query_or_frag = True
        else:
            path_raw = tail_raw
            has_query_or_frag = False
    else:
        auth_raw = (
            _strip_authority_trailing_punct(rest)
            if standalone
            else _peel_embedded_suffix(rest, prefix=prefix, suffix=suffix, is_authority=True)
        )
        path_raw = ""
        has_query_or_frag = False

    # Reject ambiguous, template-bearing, or credential-bearing authorities.
    if (
        not auth_raw
        or not auth_raw.isascii()
        or "@" in auth_raw
        or "'" in auth_raw
        or _has_template_placeholder(auth_raw)
        or any(unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES or ch.isspace() for ch in auth_raw)
    ):
        return None

    # Preserve valid RFC 3986 path punctuation verbatim on standalone URLs and before ?query/#fragment.
    # Only peel matched outer delimiters or clear outer prose punctuation when embedded in surrounding text.
    if not path_raw:
        path_clean = ""
    elif standalone or has_query_or_frag:
        path_clean = path_raw
    else:
        path_clean = _peel_embedded_suffix(path_raw, prefix=prefix, suffix=suffix, is_authority=False)

    if path_clean and (
        not path_clean.isascii()
        or _has_template_placeholder(path_clean)
        or any(unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES or ch.isspace() for ch in path_clean)
    ):
        return None

    candidate = f"{scheme}://{auth_raw}{path_clean}"
    if not candidate or len(candidate) > MAX_URL_LENGTH:
        return None
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None
    if parsed.scheme != scheme or not parsed.netloc:
        return None
    if "://" in parsed.path:
        return None
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if parsed.hostname is None:
        return None
    host = _normalize_host(parsed.hostname)
    if host is None or _is_boilerplate_host(host):
        return None
    host_part = f"[{host}]" if ":" in host else host
    netloc = f"{host_part}:{port}" if port is not None else host_part
    sanitized_path = _sanitize_url_path(parsed.path)
    # Strip query strings and fragments completely so credentials never leak into reports.
    clean_url = urlunsplit((scheme, netloc, sanitized_path, "", ""))
    if not clean_url or len(clean_url) > MAX_URL_LENGTH:
        return None
    if _has_template_placeholder(clean_url):
        return None
    return clean_url, host


def _is_legal_feature_cue(text: str) -> bool:
    if not (2 <= len(text) <= MAX_FEATURE_LENGTH):
        return False
    if "://" in text or _DIGIT_RUN_RE.search(text) is not None:
        return False
    for ch in text:
        if ch in _FORBIDDEN_FEATURE_CHARS:
            return False
        if unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES:
            return False
    return True


def _classify_feature_cue(raw: str) -> tuple[int, str] | None:
    text = raw.strip()
    if not _is_legal_feature_cue(text):
        return None
    if text in _RN_FEATURE_TOKENS:
        return (0, text)
    if len(_CJK_RE.findall(text)) >= 2:
        if len(text) > 36 or _CN_ALLOWED_RE.fullmatch(text) is None:
            return None
        if any(noise in text for noise in _CN_NOISE_SUBSTRINGS):
            return None
        if any(root in text for root in _CN_BUSINESS_ROOTS):
            return (1, text)
    return None


def _extract_rich_from_strings(
    strings: tuple[str, ...],
    member: str,
    *,
    seen_hosts: set[str],
    hosts: list[str],
    host_candidates: list[dict[str, str]],
    urls: list[dict[str, str]],
    feature_hits: dict[str, int],
    gaps: list[str],
) -> tuple[int, int, int, list[str], bool]:
    member_urls = 0
    member_seen_urls: set[str] = set()
    member_seen_hosts: set[str] = set()
    member_seen_features: set[str] = set()
    member_gaps: list[str] = []
    feature_overflow = False
    for text in strings:
        if "://" in text:
            for match in _RICH_URL_CANDIDATE_RE.finditer(text):
                start = match.start()
                if start > 0:
                    prev_ch = text[start - 1]
                    if prev_ch.isascii() and (prev_ch.isalnum() or prev_ch == "_"):
                        continue
                raw_match = match.group(0)
                if _has_ambiguous_authority_continuation(text, raw_match, match.end()):
                    continue
                prefix = text[:start]
                suffix = text[match.end() :]
                standalone = not prefix.strip() and not suffix.strip()
                sanitized = _sanitize_rich_url(
                    raw_match,
                    standalone=standalone,
                    prefix=prefix,
                    suffix=suffix,
                )
                if sanitized is None:
                    continue
                clean_url, host = sanitized
                host_admitted = host in member_seen_hosts
                if not host_admitted:
                    if host in seen_hosts:
                        if len(host_candidates) >= MAX_ENDPOINT_CANDIDATES:
                            _append_gap(gaps, "endpoint_candidates_truncated")
                            _append_gap(member_gaps, "endpoint_candidates_truncated")
                        else:
                            host_candidates.append({"host": host, "member": member})
                            member_seen_hosts.add(host)
                            host_admitted = True
                    elif (
                        len(hosts) >= MAX_ENDPOINT_CANDIDATES
                        or len(host_candidates) >= MAX_ENDPOINT_CANDIDATES
                    ):
                        _append_gap(gaps, "endpoint_candidates_truncated")
                        _append_gap(member_gaps, "endpoint_candidates_truncated")
                    else:
                        seen_hosts.add(host)
                        hosts.append(host)
                        host_candidates.append({"host": host, "member": member})
                        member_seen_hosts.add(host)
                        host_admitted = True
                if host_admitted and clean_url not in member_seen_urls:
                    if len(urls) >= MAX_URL_CANDIDATES:
                        _append_gap(gaps, "url_candidates_truncated")
                        _append_gap(member_gaps, "url_candidates_truncated")
                    else:
                        member_seen_urls.add(clean_url)
                        urls.append({"url": clean_url, "host": host, "member": member})
                        member_urls += 1
        cue = _classify_feature_cue(text)
        if cue is not None:
            priority, value = cue
            if value not in member_seen_features and len(member_seen_features) < _MAX_FEATURE_ACCUM:
                member_seen_features.add(value)
            if value in feature_hits:
                if priority < feature_hits[value]:
                    feature_hits[value] = priority
            elif len(feature_hits) >= _MAX_FEATURE_ACCUM:
                feature_overflow = True
                _append_gap(gaps, "feature_candidate_truncated")
                _append_gap(member_gaps, "feature_candidate_truncated")
            else:
                feature_hits[value] = priority
                if len(feature_hits) > MAX_FEATURE_CANDIDATES:
                    feature_overflow = True
                    _append_gap(gaps, "feature_candidate_truncated")
                    _append_gap(member_gaps, "feature_candidate_truncated")
    return member_urls, len(member_seen_hosts), len(member_seen_features), member_gaps, feature_overflow


def _is_safe_zip_member(name: str) -> bool:
    if not name or len(name) > 256 or "\x00" in name or "\\" in name or name.startswith("/"):
        return False
    parts = name.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _fold_zip_path(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def _preflight_zip_directory(data: bytes) -> tuple[int, int, str | None]:
    """Validate EOCD / ZIP64 unconditionally (matching CPython ZipFile) and walk CD records."""
    size = len(data)
    if size < 22:
        return 0, 0, "archive_decode_failed"
    eocd = -1
    if data[size - 22 : size - 18] == b"PK\x05\x06":
        if struct.unpack_from("<H", data, size - 2)[0] == 0:
            eocd = size - 22
    if eocd < 0:
        tail_start = max(0, size - 65557)
        tail = data[tail_start:]
        # Match CPython zipfile._EndRecData: single rfind from the tail without stepping backwards.
        offset = tail.rfind(b"PK\x05\x06")
        if offset < 0 or len(tail) - offset < 22:
            return 0, 0, "archive_decode_failed"
        comment_len = struct.unpack_from("<H", tail, offset + 20)[0]
        if offset + 22 + comment_len != len(tail):
            return 0, 0, "archive_decode_failed"
        eocd = tail_start + offset
    _, disk, cd_disk, disk_count, count, cd_size, cd_offset, _comment = struct.unpack_from(
        "<4s4H2LH", data, eocd
    )
    if disk or cd_disk or disk_count != count:
        return 0, 0, "archive_decode_failed"

    directory_end = eocd
    has_zip64_locator = eocd >= 20 and data[eocd - 20 : eocd - 16] == b"PK\x06\x07"
    needs_zip64 = cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF
    if has_zip64_locator:
        _, loc_disk, zip64_offset, disks = struct.unpack_from("<4sLQL", data, eocd - 20)
        if loc_disk or disks != 1 or zip64_offset < 0 or zip64_offset > eocd - 76:
            return 0, 0, "archive_decode_failed"
        sig, rec_size, _, _, z_disk, z_cd_disk, z_dcount, z_count, z_cd_size, z_cd_offset = (
            struct.unpack_from("<4sQ2H2L4Q", data, zip64_offset)
        )
        if (
            sig != b"PK\x06\x06"
            or rec_size != 44
            or z_disk
            or z_cd_disk
            or z_count != z_dcount
            or zip64_offset + 56 != eocd - 20
        ):
            return 0, 0, "archive_decode_failed"
        if (
            (count != 0xFFFF and count != z_count)
            or (disk_count != 0xFFFF and disk_count != z_dcount)
            or (cd_size != 0xFFFFFFFF and cd_size != z_cd_size)
            or (cd_offset != 0xFFFFFFFF and cd_offset != z_cd_offset)
        ):
            return 0, 0, "archive_decode_failed"
        count, cd_size, cd_offset = z_count, z_cd_size, z_cd_offset
        directory_end = zip64_offset
    elif needs_zip64:
        return 0, 0, "archive_decode_failed"

    if count > MAX_APK_MEMBERS:
        return 0, 0, "apk_member_limit_exceeded"
    if cd_size > MAX_APK_METADATA_BYTES or cd_offset < 0 or cd_offset + cd_size != directory_end:
        return 0, 0, "archive_decode_failed"
    end = cd_offset + cd_size
    cursor = cd_offset
    actual = 0
    while cursor < end:
        actual += 1
        if actual > MAX_APK_MEMBERS:
            return 0, 0, "apk_member_limit_exceeded"
        if cursor + 46 > end or data[cursor : cursor + 4] != b"PK\x01\x02":
            return 0, 0, "archive_decode_failed"
        namesize, extrasize, commentsize = struct.unpack_from("<3H", data, cursor + 28)
        next_cursor = cursor + 46 + namesize + extrasize + commentsize
        if next_cursor > end:
            return 0, 0, "archive_decode_failed"
        cursor = next_cursor
    if actual != count:
        return 0, 0, "archive_decode_failed"
    return cd_offset, actual, None


def _validate_zip_no_overlaps(data: bytes, infos: list[zipfile.ZipInfo], cd_start: int) -> str | None:
    """Reject overlapping local member regions (matching BoundedApkZip)."""
    boundary = cd_start
    for info in sorted(infos, key=lambda row: row.header_offset, reverse=True):
        offset = info.header_offset
        if offset < 0 or offset + 30 > boundary or offset + 30 > len(data):
            return "apk_zip_member_overlap"
        sig, _, _, _, _, _, _, _, _, namesize, extrasize = struct.unpack_from(
            "<4s5H3L2H", data, offset
        )
        if sig != b"PK\x03\x04":
            return "archive_local_header_invalid"
        payload_start = offset + 30 + namesize + extrasize
        if info.compress_size < 0 or payload_start > boundary or payload_start + info.compress_size > boundary:
            return "apk_zip_member_overlap"
        boundary = offset
    return None


def _has_candidate_path_collision(
    infos: list[zipfile.ZipInfo],
    candidate_names: dict[str, zipfile.ZipInfo],
) -> bool:
    """Reject directory/file path collisions involving any Hermes candidate against all entries."""
    candidate_folded = {_fold_zip_path(name) for name in candidate_names}
    candidate_parents: set[str] = set()
    for folded in candidate_folded:
        idx = folded.find("/")
        while idx != -1:
            candidate_parents.add(folded[:idx])
            idx = folded.find("/", idx + 1)

    for info in infos:
        raw_name = info.filename
        trimmed = raw_name[:-1] if raw_name.endswith("/") else raw_name
        if not trimmed:
            continue
        folded = _fold_zip_path(trimmed)
        if info.is_dir():
            if folded in candidate_folded:
                return True
        else:
            if folded in candidate_parents:
                return True
        idx = folded.find("/")
        while idx != -1:
            if folded[:idx] in candidate_folded:
                return True
            idx = folded.find("/", idx + 1)
    return False


def _validate_zip_local_header(data: bytes, info: zipfile.ZipInfo, cd_start: int) -> int:
    """Verify local ZIP file header matches Central Directory metadata and return payload offset."""
    offset = info.header_offset
    if offset < 0 or offset + 30 > cd_start or offset + 30 > len(data):
        raise _InputError("archive_local_header_invalid")
    sig, _, flags, method, _, _, crc, packed, plain, namesize, extrasize = struct.unpack_from(
        "<4s5H3L2H", data, offset
    )
    allowed_flags = 0x80E if method == zipfile.ZIP_DEFLATED else 0x808
    if (
        sig != b"PK\x03\x04"
        or method != info.compress_type
        or flags != info.flag_bits
        or (flags & ~allowed_flags)
    ):
        raise _InputError("archive_local_header_invalid")
    name_start = offset + 30
    extra_start = name_start + namesize
    payload_start = extra_start + extrasize
    if payload_start > cd_start or payload_start > len(data):
        raise _InputError("archive_local_header_invalid")
    raw_name = data[name_start:extra_start]
    try:
        decoded_name = raw_name.decode("utf-8" if (flags & 0x800) else "cp437")
    except UnicodeError as exc:
        raise _InputError("archive_local_header_invalid") from exc
    if decoded_name != info.orig_filename:
        raise _InputError("archive_local_header_invalid")
    extra = data[extra_start:payload_start]
    cursor = 0
    extended: bytes | None = None
    while cursor < len(extra):
        if cursor + 4 > len(extra):
            if not any(extra[cursor:]):
                break
            raise _InputError("archive_local_header_invalid")
        tag, length = struct.unpack_from("<HH", extra, cursor)
        cursor += 4
        if cursor + length > len(extra):
            raise _InputError("archive_local_header_invalid")
        if tag == 1:
            if extended is not None:
                raise _InputError("archive_local_header_invalid")
            extended = extra[cursor : cursor + length]
        cursor += length
    if not (flags & 8):
        ext_off = 0
        sizes = [plain, packed]
        for idx, sz in enumerate(sizes):
            if sz == 0xFFFFFFFF:
                if extended is None or len(extended) < ext_off + 8:
                    raise _InputError("archive_local_header_invalid")
                sizes[idx] = struct.unpack_from("<Q", extended, ext_off)[0]
                ext_off += 8
        if sizes != [info.file_size, info.compress_size] or crc != info.CRC:
            raise _InputError("archive_local_header_invalid")
    if info.compress_size < 0 or payload_start + info.compress_size > cd_start:
        raise _InputError("archive_local_header_invalid")
    return payload_start


def _read_zip_member_bounded(
    data: bytes,
    info: zipfile.ZipInfo,
    cd_start: int,
    cap: int,
) -> bytes:
    if info.flag_bits & 0x1:
        raise _InputError("encrypted_archive_member")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise _InputError("apk_zip_unsupported_compression")
    payload_start = _validate_zip_local_header(data, info, cd_start)
    if info.file_size > cap:
        raise _InputError("hbc_member_oversize")
    payload_end = payload_start + info.compress_size
    if info.compress_type == zipfile.ZIP_STORED:
        if info.compress_size != info.file_size:
            raise _InputError("archive_decode_failed")
        payload = data[payload_start:payload_end]
        if len(payload) != info.file_size or (zlib.crc32(payload) & 0xFFFFFFFF) != info.CRC:
            raise _InputError("archive_decode_failed")
        return payload

    decoder = zlib.decompressobj(-15)
    pos = payload_start
    pending = b""
    full = False
    size = 0
    checksum = 0
    chunks: list[bytes] = []
    while not decoder.eof:
        if not pending and not full:
            if pos >= payload_end:
                raise _InputError("archive_decode_failed")
            step = min(_READ_CHUNK_BYTES, payload_end - pos)
            pending = data[pos : pos + step]
            pos += step
        bound = min(_READ_CHUNK_BYTES, cap - size + 1, info.file_size - size + 1)
        if bound <= 0:
            raise _InputError("hbc_member_oversize" if size >= cap else "archive_decode_failed")
        out = decoder.decompress(pending, max_length=bound)
        pending = decoder.unconsumed_tail
        full = len(out) == bound
        size += len(out)
        if size > cap:
            raise _InputError("hbc_member_oversize")
        if size > info.file_size:
            raise _InputError("archive_decode_failed")
        if out:
            checksum = zlib.crc32(out, checksum)
            chunks.append(out)
    if (
        pos != payload_end
        or pending
        or decoder.unused_data
        or size != info.file_size
        or (checksum & 0xFFFFFFFF) != info.CRC
    ):
        raise _InputError("archive_decode_failed")
    return b"".join(chunks)


def _peek_zip_member_magic(
    data: bytes,
    info: zipfile.ZipInfo,
    cd_start: int,
) -> int | None:
    if info.flag_bits & 0x1:
        raise _InputError("encrypted_archive_member")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise _InputError("apk_zip_unsupported_compression")
    payload_start = _validate_zip_local_header(data, info, cd_start)
    payload_end = payload_start + info.compress_size
    if info.compress_type == zipfile.ZIP_STORED:
        if info.compress_size != info.file_size:
            raise _InputError("archive_decode_failed")
        head = data[payload_start : min(payload_start + 8, payload_end)]
    else:
        decoder = zlib.decompressobj(-15)
        pos = payload_start
        chunks: list[bytes] = []
        got = 0
        while got < 8 and not decoder.eof:
            if pos >= payload_end:
                break
            comp = data[pos : min(pos + 65536, payload_end)]
            pos += len(comp)
            piece = decoder.decompress(comp, max_length=8 - got)
            if piece:
                chunks.append(piece)
                got += len(piece)
            while got < 8 and decoder.unconsumed_tail and not decoder.eof:
                piece = decoder.decompress(decoder.unconsumed_tail, max_length=8 - got)
                if not piece:
                    break
                chunks.append(piece)
                got += len(piece)
        if got < 8 and not decoder.eof:
            raise _InputError("archive_decode_failed")
        head = b"".join(chunks)
    if len(head) < 8:
        return None
    (magic,) = struct.unpack_from("<Q", head, 0)
    return int(magic)


def _finalize_features(
    feature_hits: dict[str, int],
    *,
    overflow: bool = False,
) -> tuple[list[str], bool]:
    ordered = sorted(feature_hits.items(), key=lambda item: (item[1], len(item[0]), item[0]))
    truncated = overflow or len(ordered) > MAX_FEATURE_CANDIDATES
    return [value for value, _ in ordered[:MAX_FEATURE_CANDIDATES]], truncated


def _inspect_apk_zip_rich(data: bytes) -> dict[str, Any]:
    expected_cd_offset, expected_count, preflight_err = _preflight_zip_directory(data)
    if preflight_err is not None:
        return _fail_rich_payload(preflight_err)

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, NotImplementedError, RuntimeError):
        return _fail_rich_payload("archive_decode_failed")

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_APK_MEMBERS:
            return _fail_rich_payload("apk_member_limit_exceeded")
        if zf.start_dir != expected_cd_offset or len(infos) != expected_count:
            return _fail_rich_payload("archive_decode_failed")
        cd_start = expected_cd_offset
        overlap_err = _validate_zip_no_overlaps(data, infos, cd_start)
        if overlap_err is not None:
            return _fail_rich_payload(overlap_err)

        folded_counts: dict[str, int] = {}
        explicit_hbc_infos: list[zipfile.ZipInfo] = []
        bundle_infos: list[zipfile.ZipInfo] = []
        for info in infos:
            name = info.filename
            if info.is_dir():
                continue
            folded_all = _fold_zip_path(name)
            folded_counts[folded_all] = folded_counts.get(folded_all, 0) + 1
            low = name.lower()
            is_hbc = low.endswith(".hbc")
            is_bundle = low.startswith("assets/") and low.endswith(".bundle")
            if not (is_hbc or is_bundle):
                continue
            if info.orig_filename != name or not _is_safe_zip_member(name):
                return _fail_rich_payload("archive_member_path_invalid")
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                return _fail_rich_payload("apk_zip_unsupported_member_type")
            if info.flag_bits & 0x1:
                return _fail_rich_payload("encrypted_archive_member")
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                return _fail_rich_payload("apk_zip_unsupported_compression")
            if is_hbc:
                explicit_hbc_infos.append(info)
            else:
                bundle_infos.append(info)

        # Identify actual HBC members BEFORE checking case-folded duplicate collisions so
        # unrelated plain-JS .bundle case siblings do not abort valid HBC extraction.
        actual_hbc_infos: list[zipfile.ZipInfo] = list(explicit_hbc_infos)
        for info in bundle_infos:
            if info.file_size < 8:
                continue
            try:
                magic = _peek_zip_member_magic(data, info, cd_start)
            except _InputError as exc:
                return _fail_rich_payload(exc.reason)
            except (
                zipfile.BadZipFile,
                zlib.error,
                EOFError,
                OSError,
                NotImplementedError,
                RuntimeError,
            ):
                return _fail_rich_payload("archive_decode_failed")
            if magic in (MAGIC, DELTA_MAGIC):
                actual_hbc_infos.append(info)

        if not actual_hbc_infos:
            return _fail_rich_payload("no_hbc_members")

        by_name: dict[str, zipfile.ZipInfo] = {}
        for info in actual_hbc_infos:
            folded = _fold_zip_path(info.filename)
            if folded_counts.get(folded, 0) > 1 or info.filename in by_name:
                return _fail_rich_payload("apk_zip_duplicate_member")
            by_name[info.filename] = info

        if _has_candidate_path_collision(infos, by_name):
            return _fail_rich_payload("apk_zip_path_collision")

        explicit_hbc = sorted(name for name in by_name if name.lower().endswith(".hbc"))
        bundle_names: list[str] = []
        if _RN_DEFAULT_BUNDLE in by_name:
            bundle_names.append(_RN_DEFAULT_BUNDLE)
        bundle_names.extend(
            sorted(
                name
                for name in by_name
                if not name.lower().endswith(".hbc") and name != _RN_DEFAULT_BUNDLE
            )
        )
        candidates: list[str] = [*explicit_hbc, *bundle_names]

        selected: list[str] = []
        skipped_members: list[str] = []
        gaps: list[str] = []
        total_declared = 0
        for name in candidates:
            if len(selected) >= MAX_HBC_MEMBERS:
                if len(skipped_members) < MAX_HBC_MEMBERS:
                    skipped_members.append(name)
                _append_gap(gaps, "hbc_member_limit_exceeded")
                continue
            info = by_name[name]
            if info.file_size > MAX_HBC_MEMBER_BYTES:
                if len(skipped_members) < MAX_HBC_MEMBERS:
                    skipped_members.append(name)
                _append_gap(gaps, "hbc_member_oversize")
                continue
            if total_declared + info.file_size > MAX_HBC_TOTAL_BYTES:
                if len(skipped_members) < MAX_HBC_MEMBERS:
                    skipped_members.append(name)
                _append_gap(gaps, "hbc_total_budget_exceeded")
                continue
            selected.append(name)
            total_declared += info.file_size

        if not selected:
            return _fail_rich_payload(
                gaps[0] if gaps else "hbc_member_oversize",
                coverage_gaps=gaps,
                member_count=len(candidates),
                skipped_members=skipped_members,
            )

        versions: set[int] = set()
        inspected_members: list[str] = []
        member_results: list[dict[str, Any]] = []
        seen_hosts: set[str] = set()
        hosts: list[str] = []
        host_candidates: list[dict[str, str]] = []
        urls: list[dict[str, str]] = []
        feature_hits: dict[str, int] = {}
        feature_overflow = False
        ok_count = 0
        failed_count = 0
        actual_total = 0

        for name in selected:
            remaining_budget = MAX_HBC_TOTAL_BYTES - actual_total
            if remaining_budget <= 0:
                _append_gap(gaps, "hbc_total_budget_exceeded")
                failed_count += 1
                member_results.append({
                    "member": name,
                    "status": "failed",
                    "bytecode_version": None,
                    "coverage_gap": "hbc_total_budget_exceeded",
                    "url_count": 0,
                    "host_count": 0,
                    "feature_count": 0,
                })
                continue
            cap = min(MAX_HBC_MEMBER_BYTES, remaining_budget)
            try:
                payload = _read_zip_member_bounded(data, by_name[name], cd_start, cap)
            except _InputError as exc:
                code = _sanitize_gap_code(exc.reason, "hbc_member_oversize")
                _append_gap(gaps, code)
                failed_count += 1
                member_results.append({
                    "member": name,
                    "status": "failed",
                    "bytecode_version": None,
                    "coverage_gap": code,
                    "url_count": 0,
                    "host_count": 0,
                    "feature_count": 0,
                })
                continue
            except (
                zipfile.BadZipFile,
                zlib.error,
                EOFError,
                OSError,
                NotImplementedError,
                RuntimeError,
            ):
                _append_gap(gaps, "archive_decode_failed")
                failed_count += 1
                member_results.append({
                    "member": name,
                    "status": "failed",
                    "bytecode_version": None,
                    "coverage_gap": "archive_decode_failed",
                    "url_count": 0,
                    "host_count": 0,
                    "feature_count": 0,
                })
                continue
            actual_total += len(payload)

            try:
                version, strings = extract_strings_with_version(payload)
            except HbcError as exc:
                code = _sanitize_gap_code(exc.reason, "hbc_invalid")
                _append_gap(gaps, code)
                failed_count += 1
                member_results.append({
                    "member": name,
                    "status": "failed",
                    "bytecode_version": None,
                    "coverage_gap": code,
                    "url_count": 0,
                    "host_count": 0,
                    "feature_count": 0,
                })
                continue

            ok_count += 1
            versions.add(version)
            inspected_members.append(name)
            m_urls, m_hosts, m_feats, m_gaps, m_overflow = _extract_rich_from_strings(
                strings,
                name,
                seen_hosts=seen_hosts,
                hosts=hosts,
                host_candidates=host_candidates,
                urls=urls,
                feature_hits=feature_hits,
                gaps=gaps,
            )
            feature_overflow = feature_overflow or m_overflow
            member_results.append({
                "member": name,
                "status": "ok",
                "bytecode_version": version,
                "coverage_gap": m_gaps[0] if m_gaps else None,
                "url_count": m_urls,
                "host_count": m_hosts,
                "feature_count": m_feats,
            })

        if ok_count == 0:
            return _fail_rich_payload(
                gaps[0] if gaps else "hbc_invalid",
                coverage_gaps=gaps,
                member_count=len(candidates),
                member_results=member_results,
                skipped_members=skipped_members,
            )

        features, feat_truncated = _finalize_features(feature_hits, overflow=feature_overflow)
        if feat_truncated:
            _append_gap(gaps, "feature_candidate_truncated")
        status = "ok" if (failed_count == 0 and not skipped_members and not gaps) else "partial"
        return {
            "status": status,
            "coverage_gap": gaps[0] if gaps else None,
            "coverage_gaps": gaps,
            "bytecode_versions": sorted(versions),
            "member_count": len(candidates),
            "inspected_members": inspected_members,
            "member_results": member_results,
            "skipped_members": skipped_members,
            "endpoint_candidates": hosts,
            "host_candidates": host_candidates,
            "url_candidates": urls,
            "feature_candidates": features,
        }


def inspect_file_rich(
    path: str,
    *,
    max_bytes: int = MAX_APK_BYTES,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Inspect a standalone `.hbc` file or APK ZIP archive for rich static Hermes candidates."""
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or _SHA256_RE.fullmatch(expected_sha256) is None:
            return _fail_rich_payload("sample_sha256_missing_or_invalid")

    try:
        data = _read_regular_file(path, max_bytes=max_bytes)
    except _InputError as exc:
        return _fail_rich_payload(exc.reason)

    if expected_sha256 is not None and hashlib.sha256(data).hexdigest() != expected_sha256:
        return _fail_rich_payload("sample_sha256_mismatch")

    if len(data) >= 8:
        (magic,) = struct.unpack_from("<Q", data, 0)
        if magic in (MAGIC, DELTA_MAGIC):
            try:
                version, strings = extract_strings_with_version(data)
            except HbcError as exc:
                code = _sanitize_gap_code(exc.reason, "hbc_invalid")
                return _fail_rich_payload(
                    code,
                    coverage_gaps=[code],
                    member_count=1,
                    member_results=[{
                        "member": _STANDALONE_MEMBER,
                        "status": "failed",
                        "bytecode_version": None,
                        "coverage_gap": code,
                        "url_count": 0,
                        "host_count": 0,
                        "feature_count": 0,
                    }],
                )
            seen_hosts: set[str] = set()
            hosts: list[str] = []
            host_candidates: list[dict[str, str]] = []
            urls: list[dict[str, str]] = []
            feature_hits: dict[str, int] = {}
            gaps: list[str] = []
            m_urls, m_hosts, m_feats, m_gaps, m_overflow = _extract_rich_from_strings(
                strings,
                _STANDALONE_MEMBER,
                seen_hosts=seen_hosts,
                hosts=hosts,
                host_candidates=host_candidates,
                urls=urls,
                feature_hits=feature_hits,
                gaps=gaps,
            )
            features, feat_truncated = _finalize_features(feature_hits, overflow=m_overflow)
            if feat_truncated:
                _append_gap(gaps, "feature_candidate_truncated")
                _append_gap(m_gaps, "feature_candidate_truncated")
            return {
                "status": "partial" if gaps else "ok",
                "coverage_gap": gaps[0] if gaps else None,
                "coverage_gaps": gaps,
                "bytecode_versions": [version],
                "member_count": 1,
                "inspected_members": [_STANDALONE_MEMBER],
                "member_results": [{
                    "member": _STANDALONE_MEMBER,
                    "status": "ok",
                    "bytecode_version": version,
                    "coverage_gap": m_gaps[0] if m_gaps else None,
                    "url_count": m_urls,
                    "host_count": m_hosts,
                    "feature_count": m_feats,
                }],
                "skipped_members": [],
                "endpoint_candidates": hosts,
                "host_candidates": host_candidates,
                "url_candidates": urls,
                "feature_candidates": features,
            }

    if len(data) >= 4 and data[:4] in _ZIP_SIGNATURES:
        return _inspect_apk_zip_rich(data)

    return _fail_rich_payload("not_hbc")


def inspect_file(path: str, *, max_bytes: int = MAX_INPUT_BYTES) -> dict[str, Any]:
    try:
        data = _read_regular_file(path, max_bytes=max_bytes)
        strings = extract_strings(data)
    except _InputError as exc:
        return _fail_payload(exc.reason)
    except HbcError as exc:
        return _fail_payload(_sanitize_gap_code(exc.reason, "hbc_invalid"))

    hosts, truncated = _extract_endpoint_candidates(strings)
    return {
        "status": "ok",
        "coverage_gap": "endpoint_candidates_truncated" if truncated else None,
        "endpoint_candidates": hosts,
    }


def _parse_rich_args(args: list[str]) -> tuple[str | None, str | None]:
    expected_sha256: str | None = None
    target: str | None = None
    idx = 1
    while idx < len(args):
        token = args[idx]
        if token == "--expected-sha256":
            if idx + 1 >= len(args) or expected_sha256 is not None:
                return None, None
            expected_sha256 = args[idx + 1]
            idx += 2
            continue
        if token.startswith("--") or target is not None:
            return None, None
        target = token
        idx += 1
    return target, expected_sha256


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] == "--rich":
        target, expected_sha256 = _parse_rich_args(args)
        if target is None:
            payload = _fail_rich_payload("invalid_arguments")
        else:
            payload = inspect_file_rich(target, expected_sha256=expected_sha256)
    elif len(args) != 1:
        payload = _fail_payload("invalid_arguments")
    else:
        payload = inspect_file(args[0])
    sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

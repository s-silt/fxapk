"""Offline H5 sideload induction and visible DOM business-surface analyzer (M2).

Scans both direct WebContext text evidence (.html/.htm/.body/.body.txt/.js/.mjs/.cjs)
and HAR decoded response bodies within strict per-file and total character budgets.

Hardened against CPython HTMLParser DoS / AssertionError bugs
(CVE-2025-6069 / CVE-2025-69534 / CVE-2026-15308) and regex backtracking:
- Per-file DOM scan capped at 512 KiB chars; total scan capped at 4,000,000 chars.
- Linear O(N) pre-feed HTML sanitizer neutralizes comments (including HTML5
  abrupt ``<!-->``/``<!--->``), malformed ``<![``, excess ``<!`` (>64), ``<?``
  PIs, bogus ``</``, and unclosed/overlong ``<tag`` starts before ``HTMLParser``.
- Strictly single-shot ``feed()`` + ``close()`` (never chunk-fed in a loop).
- Bounded DOM node count (10,000), void-element-aware stack depth (128), and
  explicit ``except (AssertionError, ValueError)`` logged as coverage gaps.
- All extracted URLs/image refs strip credentials, query strings, and fragments,
  and reject non-web schemes (``file:``, ``javascript:``, ``data:``) and local paths.
"""

from __future__ import annotations

import base64
import binascii
import logging
import posixpath
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlsplit

from fxapk.analyzers._common import EndpointCollector, truncate
from fxapk.analyzers.web_evidence import (
    _add_endpoint,
    _iter_script_blocks,
    _iter_text,
    _web_ref,
    coverage_meta_categories_for,
)
from fxapk.core.models import AnalyzerResult, Finding, Severity
from fxapk.core.registry import BaseAnalyzer

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

MAX_DOM_SCAN_CHARS: int = 512 * 1024
MAX_TOTAL_SCAN_CHARS: int = 4_000_000
MAX_SIDELOAD_FILES: int = 128
MAX_HTML_DECLARATIONS: int = 64
MAX_TAG_SPAN: int = 4096
MAX_DOM_NODES: int = 10_000
MAX_DOM_DEPTH: int = 128
MAX_JS_DECODE_BUDGET: int = 65_536
MAX_JS_DECODE_CALLS: int = 64
MAX_EVIDENCE_REFS: int = 24
MAX_EXTRACTED_URLS: int = 40
MAX_REF_LEN: int = 256

_SIDELOAD_SUFFIXES: tuple[str, ...] = (
    ".html",
    ".htm",
    ".body",
    ".body.txt",
    ".js",
    ".mjs",
    ".cjs",
)

_SKIP_CODE_TAGS: frozenset[str] = frozenset(
    {"template", "noscript", "style", "script"}
)

_BLOCK_TEXT_TAGS: frozenset[str] = frozenset(
    {
        "div",
        "p",
        "li",
        "tr",
        "td",
        "th",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "br",
        "hr",
        "section",
        "article",
        "header",
        "footer",
        "nav",
        "main",
        "form",
        "table",
        "ul",
        "ol",
        "blockquote",
        "pre",
        "option",
        "dt",
        "dd",
    }
)

_P_CLOSERS: frozenset[str] = frozenset(
    {
        "address",
        "article",
        "aside",
        "blockquote",
        "details",
        "dialog",
        "dir",
        "div",
        "dl",
        "fieldset",
        "figcaption",
        "figure",
        "footer",
        "form",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hgroup",
        "hr",
        "main",
        "menu",
        "nav",
        "ol",
        "p",
        "pre",
        "search",
        "section",
        "table",
        "ul",
    }
)
_P_STOP_TAGS: frozenset[str] = frozenset(
    {"td", "th", "caption", "template", "body", "html", "applet", "marquee", "object"}
)
_AUTO_CLOSE_RULES: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "li": (frozenset({"li", "p"}), frozenset({"ul", "ol", "menu", "dir", "template", "table", "td", "th", "body", "html"})),
    "dt": (frozenset({"dt", "dd", "p"}), frozenset({"dl", "template", "table", "td", "th", "body", "html"})),
    "dd": (frozenset({"dt", "dd", "p"}), frozenset({"dl", "template", "table", "td", "th", "body", "html"})),
    "option": (frozenset({"option"}), frozenset({"select", "optgroup", "template", "body", "html"})),
    "optgroup": (frozenset({"option", "optgroup"}), frozenset({"select", "template", "body", "html"})),
    "td": (frozenset({"td", "th"}), frozenset({"tr", "thead", "tbody", "tfoot", "table", "template", "body", "html"})),
    "th": (frozenset({"td", "th"}), frozenset({"tr", "thead", "tbody", "tfoot", "table", "template", "body", "html"})),
    "tr": (frozenset({"td", "th", "tr"}), frozenset({"thead", "tbody", "tfoot", "table", "template", "body", "html"})),
    "thead": (frozenset({"td", "th", "tr", "thead", "tbody", "tfoot", "colgroup"}), frozenset({"table", "template", "body", "html"})),
    "tbody": (frozenset({"td", "th", "tr", "thead", "tbody", "tfoot", "colgroup"}), frozenset({"table", "template", "body", "html"})),
    "tfoot": (frozenset({"td", "th", "tr", "thead", "tbody", "tfoot", "colgroup"}), frozenset({"table", "template", "body", "html"})),
    "colgroup": (frozenset({"colgroup"}), frozenset({"table", "template", "body", "html"})),
}

_VOID_TAGS: frozenset[str] = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)

_NON_BUSINESS_INPUT_TYPES: frozenset[str] = frozenset(
    {"search", "checkbox", "radio", "hidden", "submit", "button", "reset", "image"}
)

_IGNORED_LINK_RELS: frozenset[str] = frozenset(
    {"canonical", "stylesheet", "alternate", "icon", "shortcut", "preload", "prefetch", "dns-prefetch"}
)

_DISALLOWED_SCHEMES: frozenset[str] = frozenset(
    {"file", "javascript", "data", "mailto", "blob", "vbscript", "about"}
)

# --- (a) Anti-intercept / OEM Pure Mode bypass guidance ---
_ANTI_INTERCEPT_DIRECT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("close_pure_mode", re.compile(r"(?:关闭|退出|解除|停用)[^\n]{0,8}纯净模式")),
    ("close_enhanced_guard", re.compile(r"(?:关闭|取消|退出)[^\n]{0,8}增强防护")),
    ("single_install_auth", re.compile(r"单次安装授权|单次授权安装")),
    ("ignore_risk_install", re.compile(r"(?:无视|忽略|跳过)风险[^\n]{0,8}(?:继续)?安装")),
    ("offline_airplane_install", re.compile(r"(?:断网|断开网络|开启?飞行模式)[^\n]{0,10}安装")),
)
_UNKNOWN_SOURCE_TOGGLE_RE = re.compile(r"(?:允许|开启)[^\n]{0,8}(?:安装)?未知(?:来源|应用)")
_CONTINUE_INSTALL_RE = re.compile(r"(?:仍然|继续|强制)安装")
_RISK_WARNING_CONTEXT_RE = re.compile(r"(?:风险|报毒|拦截|病毒|防护|安全提示)")
_TUTORIAL_IMAGE_TOKEN_RE = re.compile(
    r"(?:pure[_-]?mode|install[_-]?(?:step|guide|tip|help)|anti[_-]?(?:virus|risk)|"
    r"trust[_-]?(?:cert|app|profile)|unknown[_-]?source|chunjing|fanglanjie|anzhuang[_-]?step)",
    re.IGNORECASE,
)
_EVASION_IMAGE_TOKEN_RE = re.compile(
    r"(?:pure[_-]?mode|anti[_-]?(?:virus|risk)|trust[_-]?(?:cert|app|profile)|chunjing|fanglanjie)",
    re.IGNORECASE,
)
_SCRIPT_CLOSE_RE = re.compile(r"</script(?=[\s/>])", re.IGNORECASE)
_STYLE_CLOSE_RE = re.compile(r"</style(?=[\s/>])", re.IGNORECASE)
_RAW_CLOSE_MAX_SPAN = 256

# --- (b) Clipboard invite / channel attribution bridge ---
_CLIPBOARD_API_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("navigator_clipboard_write", re.compile(r"navigator\s*\.\s*clipboard\s*\.\s*writeText\s*\(")),
    ("exec_command_copy", re.compile(r"execCommand\s*\(\s*['\"]copy['\"]\s*\)")),
    ("clipboard_js", re.compile(r"new\s+ClipboardJS\s*\(")),
)
_URL_PARAM_EXTRACT_RE = re.compile(
    r"URLSearchParams|location\s*\.\s*(?:search|hash)|getQueryString|getUrlParam",
    re.IGNORECASE,
)
_ATTRIBUTION_TOKEN_RE = re.compile(
    r"(?:invite[_-]?code|referral[_-]?code|channel[_-]?code|agent[_-]?id|aff[_-]?code|"
    r"spread[_-]?code|promo[_-]?code|share[_-]?code|邀请码|推荐码|渠道码|推广码|代理码)",
    re.IGNORECASE,
)
_CHECKSUM_ONLY_RE = re.compile(
    r"^(?:"
    r"(?:(?:sha-?(?:1|224|256|384|512)|md5|crc32|checksum|digest|hash)(?:[ \t]*[:=-][ \t]*|[ \t]+))?"
    r"(?:[0-9a-fA-F]{32,128}|[0-9a-fA-F]{8})(?:[ \t]+[^\s/\\]{1,128})?"
    r"|sha(?:256|384|512)-[A-Za-z0-9+/]{32,128}={0,2}"
    r")$",
    re.IGNORECASE,
)
_HEX_ONLY_8PLUS_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_INVITE_CODE_COMPACT_RE = re.compile(
    r"^(?:INV|VIP|AG|AGENT|REF|PROMO|CODE|CH)(?:[-_:](?=[A-Z0-9]{2,16}$)(?=[A-Z0-9]*\d)[A-Z0-9]{2,16}|(?=[0-9A-Z]*\d)[0-9A-Z]{4,12})$",
    re.IGNORECASE,
)
_CLIP_LITERAL_ARG_RE = re.compile(r"""\s*(['"])([^'"\r\n]{1,512})\1\s*\)""")
_CLIPBOARD_LOCAL_WINDOW = 1024
_DOWNLOAD_COUPLE_RE = re.compile(
    r"(?:download|downApk|installApp|openApp|apkUrl|\.apk(?=[?#'\"\s]|$)|itms-services://|\.mobileconfig(?=[?#'\"\s]|$))",
    re.IGNORECASE,
)

# --- (c) Dual-platform sideload trampoline (strictly linear, single-pass regexes) ---
_WEB_URL_TOKEN_RE = re.compile(
    r"https?://[^\s'\"`<>\\,;)]{4,520}",
    re.IGNORECASE,
)
_APK_RELATIVE_RE = re.compile(
    r"(['\"])([A-Za-z0-9._/\-]{1,259}\.apk)(?:[?#][^'\"<>]{0,128})?\1",
    re.IGNORECASE,
)
_APK_JS_REDIRECT_RE = re.compile(
    r"(?:location(?:\s*\.\s*href)?\s*=\s*|window\s*\.\s*open\s*\(\s*)(?=\S)[^\n;,})]{0,180}(?:\.apk(?=[?#'\"\s)]|$)|/download/apk\b)",
    re.IGNORECASE,
)
_META_REFRESH_URL_RE = re.compile(
    r"(?:^|[;\s])url\s*=\s*['\"]?([^'\"\s;>]{1,1024})",
    re.IGNORECASE,
)
_ITMS_SERVICES_RE = re.compile(
    r"itms-services://[^\s'\"`<>\\,;)]{4,512}",
    re.IGNORECASE,
)
_IOS_RELATIVE_QUOTED_RE = re.compile(
    r"(['\"])([A-Za-z0-9._/\-]{1,259}\.(?:mobileconfig|plist|ipa))(?:[?#][^'\"<>]{0,128})?\1",
    re.IGNORECASE,
)
_IOS_TRUST_GUIDE_A_RE = re.compile(r"VPN与设备管理|设备管理|描述文件与设备管理")
_IOS_TRUST_GUIDE_B_RE = re.compile(r"信任[^\n]{0,16}(?:企业|开发者|应用|描述文件)")
_DECLARED_SHA256_RE = re.compile(
    r"(?:apk[_-]?sha256|package[_-]?sha256|installer[_-]?sha256)[ \t]*[:=][ \t]*['\"]([0-9a-fA-F]{64})['\"]",
    re.IGNORECASE,
)
_DECLARED_PKG_RE = re.compile(
    r"(?:package[_-]?name|application[_-]?id|apk[_-]?package)[ \t]*[:=][ \t]*['\"]([A-Za-z][A-Za-z0-9_]{0,63}(?:\.[A-Za-z0-9_]{1,63}){1,15})['\"]",
    re.IGNORECASE,
)

# --- (d) Visible business DOM topology ---
_INVITE_INPUT_RE = re.compile(
    r"(?:invite|referral|agent[_-]?code|邀请码|推荐码|安全码|代理码)",
    re.IGNORECASE,
)
_OPTIONAL_PROMO_INPUT_RE = re.compile(
    r"(?:选填|optional|coupon|promo|优惠码|折扣码)",
    re.IGNORECASE,
)
_ACCOUNT_INPUT_RE = re.compile(
    r"(?:user(?:name)?|account|phone|mobile|tel|email|login|账号|手机号|用户名)",
    re.IGNORECASE,
)
_PASSWORD_INPUT_RE = re.compile(
    r"(?:pass(?:word|wd)?|pwd|密码|登录密码)",
    re.IGNORECASE,
)
_WITHDRAW_PIN_RE = re.compile(
    r"(?:withdraw[_-]?(?:pwd|pin|pass)|pay[_-]?(?:pwd|pin|pass)|fund[_-]?(?:pwd|pin)|"
    r"trade[_-]?(?:pwd|pin)|提现密码|资金密码|交易密码|支付密码)",
    re.IGNORECASE,
)
_BANK_CARD_RE = re.compile(
    r"(?:bank[_-]?(?:card|no|num|account|name)|card[_-]?no|cardholder|银行卡号?|开户行|持卡人)",
    re.IGNORECASE,
)
_CASHIER_CHANNEL_RE = re.compile(
    r"(?:recharge[_-]?amount|pay[_-]?channel|cashier|四方|代付|充值通道|快捷充值|收银台|充值金额)",
    re.IGNORECASE,
)
_USDT_INPUT_RE = re.compile(
    r"(?:usdt|trc20|erc20|wallet[_-]?addr|充币地址|提币地址|波场地址)",
    re.IGNORECASE,
)
_LIVE_SUPPORT_RE = re.compile(
    r"(?:kefu|kf[_-]?(?:float|btn|widget|box)|livechat|online[_-]?(?:service|kf|chat|support)|"
    r"chat[_-]?widget|meiqia|crisp[_-]?chat|在线客服|联系客服|专属客服)",
    re.IGNORECASE,
)
_TRADING_TASK_RE = re.compile(
    r"(?:抢单|派单|注单|买涨|买跌|合约交易|收益榜单|佣金结算|order[_-]?grab|bet[_-]?slip|binary[_-]?option)",
    re.IGNORECASE,
)

# --- Bounded zero-execution JS literal unescaping (strictly non-backtracking) ---
_HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNI_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_UNI_BRACE_ESC_RE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}")
_FROM_CHAR_CODE_RE = re.compile(
    r"String\.fromCharCode\s*\(\s*((?:0[xX][0-9a-fA-F]{1,6}|[0-9]{1,7})(?:\s*,\s*(?:0[xX][0-9a-fA-F]{1,6}|[0-9]{1,7})){0,255})\s*\)"
)
_ATOB_RE = re.compile(r"atob[ \t]*\([ \t]*(['\"])([A-Za-z0-9+/=]{8,2048})\1[ \t]*\)")
_BRACKET_PROP_RE = re.compile(
    r"""(?<=[A-Za-z0-9_$\])])\s*\[\s*(['"])([A-Za-z_$][A-Za-z0-9_$]{0,63})\1\s*\]"""
)
_CONCAT_TRIGGER_RE = re.compile(r"""['"][ \t\r\n]*\+[ \t\r\n]*['"]""")
_WIN_PATH_RE = re.compile(r"^(?:[A-Za-z]:[/\\]|\\\\)")

# Tokens after which a `/` starts a JavaScript regex literal rather than division.
_JS_REGEX_PRECEDERS: frozenset[str] = frozenset(
    {"(", "[", "{", ",", ";", ":", "=", "!", "&", "|", "?", "+", "-", "*", "%", "^", "~", "<", ">", "\n"}
)
_JS_REGEX_KEYWORDS: frozenset[str] = frozenset(
    {"return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "yield", "await"}
)
_JS_CTRL_PAREN_KEYWORDS: frozenset[str] = frozenset({"if", "while", "for", "with"})
_JS_OBJ_PRECEDING_CHARS: frozenset[str] = frozenset(
    {"=", "(", "[", ",", ":", "?", "+", "-", "*", "%", "&", "|", "^", "~", "!", "<", ">"}
)
_JS_OBJ_PRECEDING_WORDS: frozenset[str] = frozenset(
    {"return", "case", "throw", "in", "of", "typeof", "void", "delete", "yield", "await"}
)
_JS_KEYWORD_FORBID_BRACKET: frozenset[str] = frozenset(
    {"return", "case", "throw", "in", "of", "typeof", "void", "delete", "yield", "await", "else"}
)


def _sanitize_extracted_ref(raw: str, *, allow_itms: bool = False) -> str | None:
    """Strip credentials, query strings, and fragments; reject local paths and unsafe schemes."""
    text = raw.strip()
    if not text or len(text) > 4096:
        return None
    if _WIN_PATH_RE.match(text):
        return None

    low = text.lower()
    if low.startswith("itms-services://"):
        if not allow_itms:
            return None
        try:
            parsed = urlsplit(text)
            qs = parse_qs(parsed.query)
        except ValueError:
            return "itms-services://manifest"
        nested_list = qs.get("url") or []
        if nested_list:
            nested = _sanitize_extracted_ref(nested_list[0], allow_itms=False)
            if nested and nested.startswith(("http://", "https://")):
                return truncate(f"itms-services://?action=download-manifest&url={nested}", MAX_REF_LEN)
        return "itms-services://?action=download-manifest"

    if ":" in text.split("/", 1)[0]:
        scheme = low.split(":", 1)[0]
        if scheme in _DISALLOWED_SCHEMES or scheme not in ("http", "https"):
            return None
        try:
            parsed = urlsplit(text)
            host = (parsed.hostname or "").strip().lower()
            if not host:
                return None
            port = parsed.port
        except ValueError:
            return None
        netloc = f"{host}:{port}" if port is not None else host
        clean_path = parsed.path or "/"
        return truncate(f"{parsed.scheme.lower()}://{netloc}{clean_path}", MAX_REF_LEN)

    # Relative web path: drop query & fragment, normalize slashes.
    no_qf = text.split("#", 1)[0].split("?", 1)[0].strip()
    if not no_qf or no_qf.startswith("//") or "\\" in no_qf:
        return None
    return truncate(no_qf, MAX_REF_LEN)


def _safe_image_token(raw_src: str, raw_alt: str) -> str:
    """Emit only a safe path basename or alt token (never full query-bearing URLs or local paths)."""
    cleaned = _sanitize_extracted_ref(raw_src, allow_itms=False)
    if cleaned:
        path_part = urlsplit(cleaned).path if "://" in cleaned else cleaned
        base = posixpath.basename(path_part.rstrip("/"))
        if base:
            return truncate(base, 80)
    alt = raw_alt.strip()
    return truncate(alt, 80) if alt else "tutorial_img"


def _scan_start_tag_end(text: str, idx: int, limit: int) -> int:
    """Quote-aware bounded scan for '>' ending an HTML start tag at ``idx``."""
    j = idx + 2
    while j < limit and text[j] not in " \t\r\n\f/><":
        j += 1
    if j >= limit or text[j] == "<":
        return -1
    if text[j] == ">":
        return j
    after_eq = False
    while j < limit:
        ch = text[j]
        if ch == ">":
            return j
        if ch == "<":
            return -1
        if ch in " \t\r\n\f/":
            j += 1
            continue
        if ch == "=":
            after_eq = True
            j += 1
            continue
        if after_eq and ch in ("'", '"'):
            q_end = text.find(ch, j + 1, limit)
            if q_end < 0:
                return -1
            j = q_end + 1
            after_eq = False
            continue
        if after_eq:
            while j < limit and text[j] not in " \t\r\n\f><":
                j += 1
            after_eq = False
            continue
        j += 1
    return -1


def _sanitize_html_for_parser(text: str) -> tuple[str, list[str]]:
    """Linear O(N) quote-aware pre-feed HTML sanitizer preventing CVE-2025-6069 / 69534 / 2026-15308.

    Handles:
    - HTML comments (including HTML5 abrupt ``<!-->`` and ``<!--->``) -> space-masked
    - Malformed ``<![`` marked sections (bounded search <= 4096 chars) -> space-masked
    - Excess/unclosed ``<!`` declarations (>64 or missing ``>`` within 256 chars) -> space-masked
    - ``<?`` processing instructions -> space-masked
    - Quote-aware start tag scanning up to ``MAX_TAG_SPAN`` so ``>`` / ``<!--`` inside
      quoted attributes never truncates a tag or opens a fake comment
    - ``<script ...>`` and ``<style ...>`` raw-text elements with monotonic close cursors
      (up to 256 chars before ``>``) and canonicalized ``</script>`` / ``</style>`` closers
    - Unclosed or overlong ``<tag`` / ``</tag`` (> MAX_TAG_SPAN without ``>``) -> space-masked ``<``
    """
    gaps: list[str] = []
    if "<" not in text:
        return text, gaps

    out: list[str] = []
    n = len(text)
    pos = 0
    decl_count = 0
    had_malformed_decl = False
    had_unclosed_markup = False
    no_more_comment_close = False
    next_gt = -1
    failed_tag_scan_chars = 0

    script_search_cursor = 0
    cached_script_close_start = -1
    cached_script_close_end = -1
    no_more_script_close = False

    style_search_cursor = 0
    cached_style_close_start = -1
    cached_style_close_end = -1
    no_more_style_close = False

    while pos < n:
        idx = text.find("<", pos)
        if idx < 0:
            out.append(text[pos:])
            break
        if idx > pos:
            out.append(text[pos:idx])
        if idx + 1 >= n:
            had_unclosed_markup = True
            out.append(" ")
            pos = n
            break

        nxt = text[idx + 1]
        if nxt == "!":
            # HTML comment (including HTML5 abrupt empty comments <!--> and <!--->).
            if text.startswith("<!--", idx):
                if text.startswith("<!-->", idx):
                    out.append("     ")
                    pos = idx + 5
                    continue
                if text.startswith("<!--->", idx):
                    out.append("      ")
                    pos = idx + 6
                    continue
                end = -1 if no_more_comment_close else text.find("-->", idx + 4)
                if end < 0:
                    no_more_comment_close = True
                    had_malformed_decl = True
                    out.append("    ")
                    pos = idx + 4
                    continue
                out.append(" " * (end + 3 - idx))
                pos = end + 3
                continue

            # Malformed marked section (CVE-2025-69534): bounded search prevents O(N^2).
            if text.startswith("<![", idx):
                had_malformed_decl = True
                end_cdata = text.find("]]>", idx + 3, min(idx + 4099, n))
                end_gt = text.find(">", idx + 3, min(idx + 259, n))
                if end_cdata >= 0:
                    out.append(" " * (end_cdata + 3 - idx))
                    pos = end_cdata + 3
                elif end_gt >= 0:
                    out.append(" " * (end_gt + 1 - idx))
                    pos = end_gt + 1
                else:
                    out.append("   ")
                    pos = idx + 3
                continue

            decl_count += 1
            end_gt = text.find(">", idx + 2, min(idx + 258, n))
            is_doctype = text[idx : idx + 9].lower() == "<!doctype"
            if decl_count <= MAX_HTML_DECLARATIONS and is_doctype and end_gt >= 0:
                out.append(text[idx : end_gt + 1])
                pos = end_gt + 1
                continue

            had_malformed_decl = True
            if end_gt >= 0:
                out.append(" " * (end_gt + 1 - idx))
                pos = end_gt + 1
            else:
                out.append("  ")
                pos = idx + 2
            continue

        if nxt == "?":
            # Neutralize XML/PHP processing instructions (CVE-2025-6069 vector).
            had_unclosed_markup = True
            end_gt = text.find(">", idx + 2, min(idx + MAX_TAG_SPAN, n))
            if end_gt >= 0:
                out.append(" " * (end_gt + 1 - idx))
                pos = end_gt + 1
            else:
                out.append("  ")
                pos = idx + 2
            continue

        if nxt == "/":
            if text.startswith("</>", idx):
                out.append("</>")
                pos = idx + 3
                continue
            if idx + 2 < n and text[idx + 2].isalpha():
                limit = min(idx + MAX_TAG_SPAN, n)
                end_gt = text.find(">", idx + 2, limit)
                next_lt = text.find("<", idx + 1, end_gt if end_gt >= 0 else limit)
                if end_gt >= 0 and next_lt < 0:
                    out.append(text[idx : end_gt + 1])
                    pos = end_gt + 1
                    continue
            had_unclosed_markup = True
            out.append(" ")
            pos = idx + 1
            continue

        if nxt.isalpha():
            limit = min(idx + MAX_TAG_SPAN, n)
            if next_gt < idx + 2:
                next_gt = text.find(">", idx + 2)
                if next_gt < 0:
                    next_gt = n
            if next_gt >= limit:
                end_gt = -1
            elif failed_tag_scan_chars <= MAX_DOM_SCAN_CHARS:
                end_gt = _scan_start_tag_end(text, idx, limit)
                if end_gt < 0:
                    failed_tag_scan_chars += min(MAX_TAG_SPAN, limit - idx)
            else:
                next_lt = text.find("<", idx + 1, next_gt)
                end_gt = next_gt if next_lt < 0 else -1

            if end_gt >= 0:
                is_script_open = (
                    text[idx : idx + 7].lower() == "<script"
                    and idx + 7 < n
                    and text[idx + 7] in (">", " ", "\t", "\r", "\n", "\f", "/")
                )
                is_style_open = (
                    not is_script_open
                    and text[idx : idx + 6].lower() == "<style"
                    and idx + 6 < n
                    and text[idx + 6] in (">", " ", "\t", "\r", "\n", "\f", "/")
                )
                if is_script_open:
                    search_from = max(script_search_cursor, end_gt + 1)
                    while not no_more_script_close and cached_script_close_start < end_gt + 1:
                        close_m = _SCRIPT_CLOSE_RE.search(text, search_from)
                        if close_m is None:
                            no_more_script_close = True
                            cached_script_close_start = -1
                            cached_script_close_end = -1
                            break
                        c_start = close_m.start()
                        c_end = text.find(">", c_start, min(c_start + _RAW_CLOSE_MAX_SPAN, n))
                        search_from = c_start + 8
                        script_search_cursor = search_from
                        if c_end >= 0:
                            cached_script_close_start = c_start
                            cached_script_close_end = c_end
                            break
                    if not no_more_script_close and cached_script_close_start >= end_gt + 1:
                        out.append(text[idx:cached_script_close_start])
                        out.append("</script>")
                        pos = cached_script_close_end + 1
                        cached_script_close_start = -1
                        cached_script_close_end = -1
                        continue
                    had_unclosed_markup = True
                    out.append(" ")
                    pos = idx + 1
                    continue

                if is_style_open:
                    search_from = max(style_search_cursor, end_gt + 1)
                    while not no_more_style_close and cached_style_close_start < end_gt + 1:
                        close_m = _STYLE_CLOSE_RE.search(text, search_from)
                        if close_m is None:
                            no_more_style_close = True
                            cached_style_close_start = -1
                            cached_style_close_end = -1
                            break
                        c_start = close_m.start()
                        c_end = text.find(">", c_start, min(c_start + _RAW_CLOSE_MAX_SPAN, n))
                        search_from = c_start + 7
                        style_search_cursor = search_from
                        if c_end >= 0:
                            cached_style_close_start = c_start
                            cached_style_close_end = c_end
                            break
                    if not no_more_style_close and cached_style_close_start >= end_gt + 1:
                        out.append(text[idx:cached_style_close_start])
                        out.append("</style>")
                        pos = cached_style_close_end + 1
                        cached_style_close_start = -1
                        cached_style_close_end = -1
                        continue
                    had_unclosed_markup = True
                    out.append(" ")
                    pos = idx + 1
                    continue

                out.append(text[idx : end_gt + 1])
                pos = end_gt + 1
                continue

            had_unclosed_markup = True
            out.append(" ")
            pos = idx + 1
            continue

        # Stray '<' (e.g. '< 5'): emit space so HTMLParser never enters bogustag loops.
        out.append(" ")
        pos = idx + 1

    if had_malformed_decl:
        gaps.append("malformed_or_excess_declarations")
    if had_unclosed_markup:
        gaps.append("unclosed_or_malformed_tags")
    return "".join(out), gaps


_JS_DELIM_RE = re.compile(r"['\"`/{}()]")
_TMPL_DELIM_RE = re.compile(r"[`\\]|\$\{")


def _preceding_token(source: str, start: int, pos: int, out: list[str]) -> str:
    """Return the identifier or operator token immediately preceding ``pos``."""
    k = pos - 1
    while k >= start and source[k] in " \t\r\n\f\v":
        k -= 1
    if k >= start:
        if source[k].isalnum() or source[k] in ("_", "$"):
            w = k
            while w > start and (source[w - 1].isalnum() or source[w - 1] in ("_", "$")):
                w -= 1
            return source[w : k + 1]
        if source[k] == ">" and k > start and source[k - 1] == "=":
            return "=>"
        return source[k]
    for chunk in reversed(out):
        ck = len(chunk) - 1
        while ck >= 0 and chunk[ck] in " \t\r\n\f\v":
            ck -= 1
        if ck >= 0:
            if chunk[ck].isalnum() or chunk[ck] in ("_", "$"):
                w = ck
                while w > 0 and (chunk[w - 1].isalnum() or chunk[w - 1] in ("_", "$")):
                    w -= 1
                return chunk[w : ck + 1]
            if chunk[ck] == ">" and ck > 0 and chunk[ck - 1] == "=":
                return "=>"
            return chunk[ck]
    return ""


def _allows_regex_after(source: str, start: int, end: int, prev_allows: bool) -> bool:
    """Return whether a JS `/` immediately after ``source[start:end]`` starts a regex literal."""
    k = end - 1
    while k >= start and source[k] in " \t\r\f\v":
        k -= 1
    if k < start:
        return prev_allows
    ch = source[k]
    if ch == "\n":
        return True
    if ch.isalnum() or ch in ("_", "$"):
        w_start = k
        while w_start > start and (
            source[w_start - 1].isalnum() or source[w_start - 1] in ("_", "$")
        ):
            w_start -= 1
        return source[w_start : k + 1] in _JS_REGEX_KEYWORDS
    # In JS grammar, postfix `++` / `--` can precede division `/` (e.g. `a++/b`), never a regex.
    if ch in ("+", "-") and k > start and source[k - 1] == ch:
        return False
    return ch in _JS_REGEX_PRECEDERS


def _strip_js_comments(source: str) -> str:
    """Single-pass JS comment stripper preserving strings, nested templates, and regex literals."""
    if "//" not in source and "/*" not in source:
        return source
    out: list[str] = []
    n = len(source)
    i = 0
    prev_allows_regex = True
    paren_stack: list[bool] = []
    brace_stack: list[tuple[bool, bool]] = []
    search = _JS_DELIM_RE.search
    tmpl_search = _TMPL_DELIM_RE.search

    def _scan_template(j: int) -> tuple[int, bool]:
        while j < n:
            tm = tmpl_search(source, j)
            if tm is None:
                return n, False
            p = tm.start()
            if source[p] == "\\":
                j = p + 2
                continue
            if source[p] == "`":
                return p + 1, False
            return p + 2, True
        return n, False

    while i < n:
        m = search(source, i)
        if m is None:
            out.append(source[i:])
            break
        pos = m.start()
        ch = source[pos]
        if ch in ("'", '"'):
            end_q = source.find(ch, pos + 1)
            if end_q < 0:
                out.append(source[i:])
                break
            bs = source.find("\\", pos + 1, end_q)
            if bs < 0:
                out.append(source[i : end_q + 1])
                i = end_q + 1
            else:
                j = bs
                while j < n:
                    c = source[j]
                    if c == "\\":
                        j += 2
                        continue
                    if c == ch:
                        j += 1
                        break
                    j += 1
                out.append(source[i:j])
                i = j
            prev_allows_regex = False
            continue

        if ch == "`":
            next_i, entered_expr = _scan_template(pos + 1)
            out.append(source[i:next_i])
            i = next_i
            if entered_expr:
                brace_stack.append((True, False))
                prev_allows_regex = True
            else:
                prev_allows_regex = False
            continue

        if ch == "(":
            tok = _preceding_token(source, i, pos, out)
            paren_stack.append(tok in _JS_CTRL_PAREN_KEYWORDS)
            out.append(source[i : pos + 1])
            i = pos + 1
            prev_allows_regex = True
            continue

        if ch == ")":
            out.append(source[i : pos + 1])
            i = pos + 1
            prev_allows_regex = paren_stack.pop() if paren_stack else False
            continue

        if ch == "{":
            tok = _preceding_token(source, i, pos, out)
            is_obj = (tok in _JS_OBJ_PRECEDING_CHARS or tok in _JS_OBJ_PRECEDING_WORDS) and tok != "=>"
            brace_stack.append((False, not is_obj))
            out.append(source[i : pos + 1])
            i = pos + 1
            prev_allows_regex = True
            continue

        if ch == "}":
            out.append(source[i : pos + 1])
            i = pos + 1
            if brace_stack:
                is_tmpl, allows_rx = brace_stack.pop()
                if is_tmpl:
                    next_i, entered_expr = _scan_template(i)
                    out.append(source[i:next_i])
                    i = next_i
                    if entered_expr:
                        brace_stack.append((True, False))
                        prev_allows_regex = True
                    else:
                        prev_allows_regex = False
                    continue
                prev_allows_regex = allows_rx
            else:
                prev_allows_regex = False
            continue

        # ch == "/"
        nxt = source[pos + 1] if pos + 1 < n else ""
        if nxt == "/":
            out.append(source[i:pos])
            nl = source.find("\n", pos + 2)
            if nl < 0:
                break
            out.append("\n")
            prev_allows_regex = True
            i = nl + 1
            continue
        if nxt == "*":
            prev_allows_regex = _allows_regex_after(source, i, pos, prev_allows_regex)
            out.append(source[i:pos])
            end = source.find("*/", pos + 2)
            if end < 0:
                break
            out.append(" ")
            i = end + 2
            continue

        # Single `/`: regex literal vs division operator.
        if _allows_regex_after(source, i, pos, prev_allows_regex):
            j = pos + 1
            in_class = False
            while j < n:
                rc = source[j]
                if rc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if rc == "[":
                    in_class = True
                elif rc == "]" and in_class:
                    in_class = False
                elif rc == "/" and not in_class:
                    j += 1
                    break
                elif rc == "\n":
                    j += 1
                    break
                j += 1
            out.append(source[i:j])
            i = j
            prev_allows_regex = False
            continue

        out.append(source[i : pos + 1])
        i = pos + 1
        prev_allows_regex = False
    return "".join(out)


def _fold_js_string_concats(source: str, budget: int) -> tuple[str, int]:
    """Single-pass bounded folder for adjacent single/double quoted JS string concatenations."""
    if budget <= 0 or _CONCAT_TRIGGER_RE.search(source) is None:
        return source, budget
    out: list[str] = []
    n = len(source)
    i = 0
    prev_allows_regex = True
    paren_stack: list[bool] = []
    brace_stack: list[tuple[bool, bool]] = []
    search = _JS_DELIM_RE.search
    tmpl_search = _TMPL_DELIM_RE.search

    def _scan_template(j: int) -> tuple[int, bool]:
        while j < n:
            tm = tmpl_search(source, j)
            if tm is None:
                return n, False
            p = tm.start()
            if source[p] == "\\":
                j = p + 2
                continue
            if source[p] == "`":
                return p + 1, False
            return p + 2, True
        return n, False

    def _scan_quoted_end(start_q: int, quote: str) -> int:
        j = start_q + 1
        while j < n:
            q_pos = source.find(quote, j)
            if q_pos < 0:
                return -1
            bs_pos = source.find("\\", j, q_pos)
            if bs_pos < 0:
                return q_pos
            j = bs_pos + 2
            while j < n:
                c = source[j]
                if c == "\\":
                    j += 2
                elif c == quote:
                    return j
                else:
                    j += 1
            return -1
        return -1

    while i < n:
        m = search(source, i)
        if m is None:
            out.append(source[i:])
            break
        pos = m.start()
        ch = source[pos]
        if ch in ("'", '"'):
            q_end = _scan_quoted_end(pos, ch)
            if q_end < 0:
                out.append(source[i:])
                break
            out.append(source[i:pos])
            chunks = [source[pos + 1 : q_end]]
            folded_len = len(chunks[0])
            cur_end = q_end
            merged = False
            while budget > 0 and folded_len < 4096:
                k = cur_end + 1
                while k < n and source[k] in " \t\r\n":
                    k += 1
                if k >= n or source[k] != "+":
                    break
                k += 1
                while k < n and source[k] in " \t\r\n":
                    k += 1
                if k >= n or source[k] not in ("'", '"'):
                    break
                q2 = source[k]
                q2_end = _scan_quoted_end(k, q2)
                if q2_end < 0:
                    break
                seg = source[k + 1 : q2_end]
                if q2 != ch and ch in seg:
                    break
                if folded_len + len(seg) > 4096:
                    break
                chunks.append(seg)
                folded_len += len(seg)
                budget = max(0, budget - min(budget, len(seg) + 1))
                cur_end = q2_end
                merged = True
            if merged:
                out.append(ch + "".join(chunks) + ch)
            else:
                out.append(source[pos : cur_end + 1])
            i = cur_end + 1
            prev_allows_regex = False
            continue

        if ch == "`":
            next_i, entered_expr = _scan_template(pos + 1)
            out.append(source[i:next_i])
            i = next_i
            if entered_expr:
                brace_stack.append((True, False))
                prev_allows_regex = True
            else:
                prev_allows_regex = False
            continue

        if ch == "(":
            tok = _preceding_token(source, i, pos, out)
            paren_stack.append(tok in _JS_CTRL_PAREN_KEYWORDS)
            out.append(source[i : pos + 1])
            i = pos + 1
            prev_allows_regex = True
            continue

        if ch == ")":
            out.append(source[i : pos + 1])
            i = pos + 1
            prev_allows_regex = paren_stack.pop() if paren_stack else False
            continue

        if ch == "{":
            tok = _preceding_token(source, i, pos, out)
            is_obj = (tok in _JS_OBJ_PRECEDING_CHARS or tok in _JS_OBJ_PRECEDING_WORDS) and tok != "=>"
            brace_stack.append((False, not is_obj))
            out.append(source[i : pos + 1])
            i = pos + 1
            prev_allows_regex = True
            continue

        if ch == "}":
            out.append(source[i : pos + 1])
            i = pos + 1
            if brace_stack:
                is_tmpl, allows_rx = brace_stack.pop()
                if is_tmpl:
                    next_i, entered_expr = _scan_template(i)
                    out.append(source[i:next_i])
                    i = next_i
                    if entered_expr:
                        brace_stack.append((True, False))
                        prev_allows_regex = True
                    else:
                        prev_allows_regex = False
                    continue
                prev_allows_regex = allows_rx
            else:
                prev_allows_regex = False
            continue

        if _allows_regex_after(source, i, pos, prev_allows_regex):
            j = pos + 1
            in_class = False
            while j < n:
                rc = source[j]
                if rc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if rc == "[":
                    in_class = True
                elif rc == "]" and in_class:
                    in_class = False
                elif rc == "/" and not in_class:
                    j += 1
                    break
                elif rc == "\n":
                    j += 1
                    break
                j += 1
            out.append(source[i:j])
            i = j
            prev_allows_regex = False
            continue

        out.append(source[i : pos + 1])
        i = pos + 1
        prev_allows_regex = False
    return "".join(out), budget


def _extract_js_call_decodes(text: str, budget: int) -> tuple[list[str], int]:
    """Decode bounded ``String.fromCharCode(...)`` and ``atob(...)`` literals in ``text``."""
    extras: list[str] = []

    def _safe_char(code: int) -> str | None:
        if 0x20 <= code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
            return chr(code)
        if code in (0x09, 0x0A, 0x0D):
            return chr(code)
        return None

    if "fromCharCode" in text and budget > 0:
        fcc_calls = 0
        for m in _FROM_CHAR_CODE_RE.finditer(text):
            if fcc_calls >= MAX_JS_DECODE_CALLS or budget <= 0:
                break
            fcc_calls += 1
            parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
            chars: list[str] = []
            valid = True
            for part in parts:
                if part[:2].lower() == "0x":
                    if len(part) > 8:
                        valid = False
                        break
                    code = int(part, 16)
                elif len(part) <= 7 and part.isdigit():
                    code = int(part)
                else:
                    valid = False
                    break
                ch = _safe_char(code)
                if ch is None:
                    valid = False
                    break
                chars.append(ch)
            if valid and chars:
                piece = "".join(chars)[:budget]
                budget -= len(piece)
                extras.append(piece)

    if "atob" in text and budget > 0:
        atob_calls = 0
        for m in _ATOB_RE.finditer(text):
            if atob_calls >= MAX_JS_DECODE_CALLS or budget <= 0:
                break
            atob_calls += 1
            b64_text = m.group(2)
            try:
                raw = base64.b64decode(b64_text, validate=True)
            except (binascii.Error, ValueError):
                raw = b""
            if not raw or len(raw) > min(2048, budget):
                continue
            try:
                plain = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                plain = ""
            if not plain:
                continue
            if all(ord(c) >= 32 or c in "\t\r\n" for c in plain):
                budget -= len(plain)
                extras.append(plain)

    return extras, budget


def _unescape_js_literals_bounded(source: str) -> str:
    """Bounded zero-execution decoding of string concats, escapes, bracket access, fromCharCode, and atob."""
    budget = MAX_JS_DECODE_BUDGET

    def _safe_char(code: int) -> str | None:
        if 0x20 <= code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
            return chr(code)
        if code in (0x09, 0x0A, 0x0D):
            return chr(code)
        return None

    decoded, budget = _fold_js_string_concats(source, budget)

    if "\\/" in decoded and budget > 0:
        parts = decoded.split("\\/")
        if len(parts) - 1 <= budget:
            budget -= len(parts) - 1
            decoded = "/".join(parts)
        else:
            take = budget
            budget = 0
            decoded = "/".join(parts[: take + 1]) + "\\/".join([""] + parts[take + 1 :])

    if "\\x" in decoded:
        def _repl_hex(m: re.Match[str]) -> str:
            nonlocal budget
            if budget <= 0:
                return m.group(0)
            ch = _safe_char(int(m.group(1), 16))
            if ch is None:
                return m.group(0)
            budget -= 1
            return ch

        decoded = _HEX_ESC_RE.sub(_repl_hex, decoded)

    if "\\u" in decoded:
        def _repl_u4(m: re.Match[str]) -> str:
            nonlocal budget
            if budget <= 0:
                return m.group(0)
            ch = _safe_char(int(m.group(1), 16))
            if ch is None:
                return m.group(0)
            budget -= 1
            return ch

        def _repl_ubrace(m: re.Match[str]) -> str:
            nonlocal budget
            if budget <= 0:
                return m.group(0)
            code = int(m.group(1), 16)
            ch = _safe_char(code) if code <= 0x10FFFF else None
            if ch is None:
                return m.group(0)
            budget -= 1
            return ch

        decoded = _UNI_ESC_RE.sub(_repl_u4, decoded)
        decoded = _UNI_BRACE_ESC_RE.sub(_repl_ubrace, decoded)

    if "[" in decoded and budget > 0:
        def _repl_bracket(m: re.Match[str]) -> str:
            nonlocal budget
            if budget <= 0:
                return m.group(0)
            k = m.start() - 1
            w = k
            while w >= 0 and (decoded[w].isalnum() or decoded[w] in ("_", "$")):
                w -= 1
            if decoded[w + 1 : k + 1] in _JS_KEYWORD_FORBID_BRACKET:
                return m.group(0)
            budget -= 1
            return "." + m.group(2)

        decoded = _BRACKET_PROP_RE.sub(_repl_bracket, decoded)

    extras, budget = _extract_js_call_decodes(decoded, budget)
    if extras:
        return decoded + "\n" + "\n".join(extras)
    return decoded


@dataclass
class _FormContext:
    tag: str
    input_count: int = 0
    has_password: bool = False
    has_account: bool = False
    has_invite: bool = False
    has_withdraw_pin: bool = False
    has_bank_card: bool = False
    has_usdt: bool = False
    has_cashier_hint: bool = False


@dataclass
class _DomScanResult:
    visible_text: str = ""
    tutorial_images: list[str] = field(default_factory=list)
    data_clipboard_count: int = 0
    data_clipboard_attr_values: list[str] = field(default_factory=list)
    apk_hrefs: list[str] = field(default_factory=list)
    ios_hrefs: list[str] = field(default_factory=list)
    forms: list[_FormContext] = field(default_factory=list)
    has_live_support_dom: bool = False
    has_trading_dom: bool = False
    code_block_count: int = 0
    has_article_tag: bool = False
    has_business_input: bool = False
    truncated_nodes: bool = False


def _href_extension(href: str) -> str:
    """Return lowercase path extension for web/relative hrefs; empty for unsafe schemes."""
    text = href.strip()
    if not text or _WIN_PATH_RE.match(text):
        return ""
    low = text.lower()
    if low.startswith("itms-services://"):
        return ".itms"
    if ":" in text.split("/", 1)[0]:
        scheme = low.split(":", 1)[0]
        if scheme not in ("http", "https"):
            return ""
    try:
        path = urlsplit(text).path.lower()
    except ValueError:
        return ""
    for ext in (".apk", ".mobileconfig", ".ipa", ".plist"):
        if path.endswith(ext):
            return ext
    return ""


def _is_checksum_only(val: str) -> bool:
    v = val.strip()
    if not v:
        return True
    return bool(_CHECKSUM_ONLY_RE.fullmatch(v) or _HEX_ONLY_8PLUS_RE.fullmatch(v))


def _is_clipboard_attribution(val: str) -> bool:
    v = val.strip()
    if not v or _is_checksum_only(v):
        return False
    return bool(_ATTRIBUTION_TOKEN_RE.search(v) or _INVITE_CODE_COMPACT_RE.fullmatch(v))


class _BoundedSideloadHtmlParser(HTMLParser):
    """Single-pass bounded DOM topology extractor with HTML5 optional-close stack."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.res = _DomScanResult()
        self._node_count = 0
        # Stack entries: (tag, label_pair_or_None, id_pair_or_None)
        self._tag_stack: list[tuple[str, tuple[str, list[str]] | None, tuple[str, list[str]] | None]] = []
        self._skip_depth = 0
        self._text_parts: list[str] = []
        self._text_chars = 0
        self._pending_break = False
        self._pending_space = False
        self._form_stack: list[_FormContext] = []
        self._div_input_ctx: _FormContext | None = None
        self._active_labels: list[tuple[str, list[str]]] = []
        self._labels_by_for: dict[str, str] = {}
        self._label_char_budget = 0
        self._active_ids: list[tuple[str, list[str]]] = []
        self._id_text_map: dict[str, str] = {}
        self._pending_inputs: list[tuple[_FormContext, dict[str, str], list[list[str]]]] = []
        self._clipboard_targets: list[str] = []

    def _attr_map(self, attrs: list[tuple[str, str | None]]) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in attrs:
            if k:
                out[k.lower()] = v or ""
        return out

    def _pop_tag(self) -> str:
        tag_name, label_pair, id_pair = self._tag_stack.pop()
        if tag_name in _SKIP_CODE_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        if tag_name == "form" and self._form_stack:
            self._form_stack.pop()
        if label_pair is not None:
            if self._active_labels and self._active_labels[-1] is label_pair:
                self._active_labels.pop()
            for_id, chunks = label_pair
            if for_id and for_id not in self._labels_by_for and len(self._labels_by_for) < 1024:
                lbl_txt = " ".join("".join(chunks).split())
                if lbl_txt:
                    self._labels_by_for[for_id] = lbl_txt[:256]
        if id_pair is not None:
            if self._active_ids and self._active_ids[-1] is id_pair:
                self._active_ids.pop()
            elem_id, chunks = id_pair
            if elem_id and elem_id not in self._id_text_map and len(self._id_text_map) < 1024:
                id_txt = " ".join("".join(chunks).split())
                if id_txt:
                    self._id_text_map[elem_id] = id_txt[:128]
        if self._skip_depth == 0 and tag_name in _BLOCK_TEXT_TAGS and self._text_parts:
            self._pending_break = True
            self._pending_space = False
        return tag_name

    def _auto_close_for_start(self, tag: str) -> None:
        rule = _AUTO_CLOSE_RULES.get(tag)
        if rule is None and tag in _P_CLOSERS:
            rule = (frozenset({"p"}), _P_STOP_TAGS)
        if rule is None:
            return
        targets, stop_at = rule
        pop_to: int | None = None
        for idx in range(len(self._tag_stack) - 1, -1, -1):
            open_tag = self._tag_stack[idx][0]
            if open_tag in targets:
                pop_to = idx
            elif open_tag in stop_at:
                break
        if pop_to is not None:
            while len(self._tag_stack) > pop_to:
                self._pop_tag()

    def _record_download_ref(self, ref: str, *, dl_attr: str = "") -> None:
        ext = _href_extension(ref)
        if ext == ".itms":
            safe = _sanitize_extracted_ref(ref, allow_itms=True)
            if safe and len(self.res.ios_hrefs) < MAX_EXTRACTED_URLS:
                self.res.ios_hrefs.append(safe)
        elif ext in (".mobileconfig", ".ipa", ".plist"):
            safe = _sanitize_extracted_ref(ref, allow_itms=False)
            if safe and len(self.res.ios_hrefs) < MAX_EXTRACTED_URLS:
                self.res.ios_hrefs.append(safe)
        elif ext == ".apk" or (dl_attr.lower().endswith(".apk") and _sanitize_extracted_ref(ref or dl_attr)):
            safe = _sanitize_extracted_ref(ref or dl_attr, allow_itms=False)
            if safe and len(self.res.apk_hrefs) < MAX_EXTRACTED_URLS:
                self.res.apk_hrefs.append(safe)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._node_count += 1
        if self._node_count > MAX_DOM_NODES:
            self.res.truncated_nodes = True
            return
        t = tag.lower()
        self._auto_close_for_start(t)
        is_void = t in _VOID_TAGS
        if not is_void and len(self._tag_stack) >= MAX_DOM_DEPTH:
            self.res.truncated_nodes = True
            return

        if t in ("pre", "code"):
            self.res.code_block_count += 1
        if t == "article":
            self.res.has_article_tag = True

        was_skipped = self._skip_depth > 0
        amap = self._attr_map(attrs) if (not was_skipped and t not in _SKIP_CODE_TAGS) else {}

        if not is_void:
            label_pair: tuple[str, list[str]] | None = None
            id_pair: tuple[str, list[str]] | None = None
            if not was_skipped and t not in _SKIP_CODE_TAGS:
                if t == "label" and len(self._labels_by_for) < 1024:
                    label_pair = (amap.get("for", "").strip(), [])
                elem_id = amap.get("id", "").strip()
                if elem_id and len(self._id_text_map) < 1024:
                    id_pair = (elem_id, [])
            if t in _SKIP_CODE_TAGS:
                self._skip_depth += 1
            self._tag_stack.append((t, label_pair, id_pair))
            if label_pair is not None:
                self._active_labels.append(label_pair)
            if id_pair is not None:
                self._active_ids.append(id_pair)

        if was_skipped or t in _SKIP_CODE_TAGS:
            return

        if t in _BLOCK_TEXT_TAGS and self._text_parts:
            self._pending_break = True
            self._pending_space = False

        combined_attrs = " ".join(
            amap.get(k, "")
            for k in ("id", "class", "name", "placeholder", "aria-label", "title", "alt", "src", "data-src")
        )

        if "data-clipboard-text" in amap or "data-clipboard-target" in amap:
            self.res.data_clipboard_count += 1
            val = amap.get("data-clipboard-text", "").strip()
            if val and len(self.res.data_clipboard_attr_values) < 8:
                self.res.data_clipboard_attr_values.append(truncate(val, 120))
            target = amap.get("data-clipboard-target", "").strip()
            if target and len(self._clipboard_targets) < 16:
                self._clipboard_targets.append(target[:128])

        # Download & dual-platform links (strict extension & rel filtering).
        if t in ("a", "link", "area"):
            rels = set(amap.get("rel", "").lower().split())
            if not (t == "link" and (rels & _IGNORED_LINK_RELS)):
                href = amap.get("href", "").strip()
                dl_attr = amap.get("download", "").strip()
                self._record_download_ref(href, dl_attr=dl_attr)
        elif t == "iframe":
            src = (amap.get("src") or amap.get("data-src") or "").strip()
            if src:
                self._record_download_ref(src)
        elif t == "meta":
            if amap.get("http-equiv", "").strip().lower() == "refresh":
                rm = _META_REFRESH_URL_RE.search(amap.get("content", ""))
                if rm is not None:
                    self._record_download_ref(rm.group(1))

        if t == "img":
            img_meta = " ".join(
                amap.get(k, "") for k in ("src", "data-src", "alt", "class", "id")
            )
            if _TUTORIAL_IMAGE_TOKEN_RE.search(img_meta):
                tok = _safe_image_token(amap.get("src") or amap.get("data-src") or "", amap.get("alt") or "")
                if len(self.res.tutorial_images) < 16:
                    self.res.tutorial_images.append(tok)

        if _LIVE_SUPPORT_RE.search(combined_attrs):
            self.res.has_live_support_dom = True
        if _TRADING_TASK_RE.search(combined_attrs):
            self.res.has_trading_dom = True

        if t == "form":
            ctx = _FormContext(tag="form")
            self._form_stack.append(ctx)
            self.res.forms.append(ctx)
        elif t in ("input", "textarea", "select"):
            if t in ("input", "textarea"):
                elem_id = amap.get("id", "").strip()
                elem_val = amap.get("value", "").strip()
                if elem_id and elem_val and elem_id not in self._id_text_map and len(self._id_text_map) < 1024:
                    self._id_text_map[elem_id] = elem_val[:128]
            itype = amap.get("type", "text").lower()
            if itype not in _NON_BUSINESS_INPUT_TYPES:
                self.res.has_business_input = True
                if self._form_stack:
                    fctx = self._form_stack[-1]
                else:
                    if self._div_input_ctx is None:
                        self._div_input_ctx = _FormContext(tag="implicit_container")
                        self.res.forms.append(self._div_input_ctx)
                    fctx = self._div_input_ctx
                fctx.input_count += 1
                if len(self._pending_inputs) < 1024:
                    enclosing_labels = [chunks for _, chunks in self._active_labels]
                    self._pending_inputs.append((fctx, amap, enclosing_labels))

    def _apply_input_descriptor(
        self, fctx: _FormContext, amap: dict[str, str], label_texts: list[str]
    ) -> None:
        itype = amap.get("type", "text").lower()
        parts = [
            amap.get(k, "")
            for k in ("name", "id", "placeholder", "autocomplete", "aria-label", "class")
        ]
        parts.extend(label_texts)
        descriptor = " ".join(p for p in parts if p)
        if itype == "password" or _PASSWORD_INPUT_RE.search(descriptor):
            fctx.has_password = True
        if itype in ("tel", "email") or _ACCOUNT_INPUT_RE.search(descriptor):
            fctx.has_account = True
        if _INVITE_INPUT_RE.search(descriptor) and not _OPTIONAL_PROMO_INPUT_RE.search(descriptor):
            fctx.has_invite = True
        if _WITHDRAW_PIN_RE.search(descriptor):
            fctx.has_withdraw_pin = True
        if _BANK_CARD_RE.search(descriptor):
            fctx.has_bank_card = True
        if _USDT_INPUT_RE.search(descriptor):
            fctx.has_usdt = True
        if _CASHIER_CHANNEL_RE.search(descriptor):
            fctx.has_cashier_hint = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _VOID_TAGS:
            return
        for idx in range(len(self._tag_stack) - 1, -1, -1):
            if self._tag_stack[idx][0] == t:
                while len(self._tag_stack) > idx:
                    self._pop_tag()
                return

    def handle_data(self, data: str) -> None:
        if self._node_count > MAX_DOM_NODES or self._skip_depth > 0:
            return
        if not data:
            return
        core = " ".join(data.split())
        if self._active_labels and self._label_char_budget < 65_536:
            lbl_piece = (" " if data[0].isspace() else "") + core + (" " if core and data[-1].isspace() else "")
            if lbl_piece:
                for _, chunks in self._active_labels:
                    if sum(len(c) for c in chunks) < 256:
                        take_lbl = lbl_piece[:256]
                        chunks.append(take_lbl)
                        self._label_char_budget += len(take_lbl)
        if self._active_ids:
            id_piece = (" " if data[0].isspace() else "") + core + (" " if core and data[-1].isspace() else "")
            if id_piece:
                for _, chunks in self._active_ids:
                    if sum(len(c) for c in chunks) < 128:
                        chunks.append(id_piece[:128])
        if self._text_chars >= 262_144:
            return
        if not core:
            if self._text_parts and not self._pending_break:
                self._pending_space = True
            return
        had_lead_ws = data[0].isspace()
        had_tail_ws = data[-1].isspace()
        prefix = ""
        if self._text_parts:
            if self._pending_break:
                prefix = "\n"
            elif self._pending_space or had_lead_ws:
                prefix = " "
        self._pending_break = False
        self._pending_space = had_tail_ws
        piece = prefix + core
        take = piece[: 262_144 - self._text_chars]
        if take:
            self._text_parts.append(take)
            self._text_chars += len(take)

    def finalize(self) -> _DomScanResult:
        while self._tag_stack:
            self._pop_tag()
        for fctx, amap, enclosing_labels in self._pending_inputs:
            labels = [" ".join("".join(chunks).split()) for chunks in enclosing_labels]
            input_id = amap.get("id", "").strip()
            if input_id and input_id in self._labels_by_for:
                labels.append(self._labels_by_for[input_id])
            self._apply_input_descriptor(fctx, amap, [lbl for lbl in labels if lbl])
        for target in self._clipboard_targets:
            if not target.startswith("#"):
                continue
            target_id = target[1:].strip()
            if not target_id:
                continue
            resolved = self._id_text_map.get(target_id, "").strip()
            if resolved and len(self.res.data_clipboard_attr_values) < 8:
                self.res.data_clipboard_attr_values.append(truncate(resolved, 120))
            if _ATTRIBUTION_TOKEN_RE.search(target_id) and (not resolved or not _is_checksum_only(resolved)):
                if len(self.res.data_clipboard_attr_values) < 8:
                    self.res.data_clipboard_attr_values.append(truncate(target_id, 120))
        self.res.visible_text = "".join(self._text_parts)
        return self.res


def _looks_like_html(path: str, text: str) -> bool:
    low = path.lower()
    if low.endswith((".html", ".htm", ".body")):
        return True
    if low.endswith((".js", ".mjs", ".cjs")):
        return False
    head = text.lstrip()[:256].lower()
    return head.startswith(
        (
            "<!doctype",
            "<!--",
            "<html",
            "<head",
            "<body",
            "<div",
            "<form",
            "<meta",
            "<p",
            "<a ",
            "<section",
            "<article",
            "<main",
            "<script",
            "<input",
            "<button",
            "<table",
            "<ul",
            "<ol",
            "<h1",
            "<h2",
            "<h3",
            "<span",
        )
    )


class WebSideloadSurfaceAnalyzer(BaseAnalyzer):
    """Extract bounded static H5 sideload induction and visible business DOM signals."""

    name: str = "web_sideload_surface"
    requires: list[str] = ["web"]
    meta_key_categories = {
        "web_sideload_surface": "signal",
        **coverage_meta_categories_for(name),
    }
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        collector = EndpointCollector()

        anti_text_hits: set[str] = set()
        anti_img_hits: list[str] = []
        anti_locs: list[str] = []

        clip_apis: set[str] = set()
        clip_attr_markers: set[str] = set()
        clip_coupled = False
        clip_locs: list[str] = []

        apk_urls: list[str] = []
        ios_urls: list[str] = []
        declared_sha256s: set[str] = set()
        declared_pkgs: set[str] = set()
        android_apk_trigger = False
        ios_ota_or_mobileconfig = False
        ios_trust_guide = False
        trampoline_locs: list[str] = []

        invite_only_auth_form = False
        fund_cashier_topology = False
        live_support_widget = False
        trading_task_widget = False
        matched_tuples: set[str] = set()
        biz_locs: list[str] = []

        parse_gaps: list[str] = []
        scanned_files = 0
        doc_boilerplate_isolated_files = 0
        dom_parse_failures = 0

        def _add_loc(target: list[str], loc: str) -> None:
            if loc not in target and len(target) < MAX_EVIDENCE_REFS:
                target.append(loc)

        def _add_url(target: list[str], url: str) -> None:
            if url not in target and len(target) < MAX_EXTRACTED_URLS:
                target.append(url)

        entries = _iter_text(
            ctx,
            self.name,
            _SIDELOAD_SUFFIXES,
            result,
            include_har_bodies=True,
            max_file_chars=MAX_DOM_SCAN_CHARS,
            max_total_chars=MAX_TOTAL_SCAN_CHARS,
            max_files=MAX_SIDELOAD_FILES,
            priority_suffixes=(".html", ".htm", ".body", ".body.txt"),
        )

        for path, text in entries:
            scanned_files += 1
            is_html = _looks_like_html(path, text)
            dom_res: _DomScanResult | None = None
            script_corpus_parts: list[str] = []

            if is_html:
                scan_slice = text
                if len(scan_slice) > MAX_DOM_SCAN_CHARS:
                    scan_slice = scan_slice[:MAX_DOM_SCAN_CHARS]
                    result.meta["web_sideload_surface_content_truncated"] = True

                sanitized, decl_gaps = _sanitize_html_for_parser(scan_slice)
                if decl_gaps:
                    parse_gaps.extend(decl_gaps)
                    result.meta["web_sideload_surface_content_truncated"] = True

                parser = _BoundedSideloadHtmlParser()
                try:
                    # Strictly single-shot feed() + close() (mitigates CVE-2026-15308).
                    parser.feed(sanitized)
                    parser.close()
                    dom_res = parser.finalize()
                    if dom_res.truncated_nodes:
                        parse_gaps.append("dom_node_or_depth_cap")
                        result.meta["web_sideload_surface_content_truncated"] = True
                except (AssertionError, ValueError) as exc:
                    dom_parse_failures += 1
                    parse_gaps.append(f"html_parser_{type(exc).__name__}")
                    logger.warning(
                        "[%s] HTMLParser failed on %s (%s); recorded coverage gap",
                        self.name,
                        path,
                        type(exc).__name__,
                    )
                    dom_res = parser.finalize()

                # Extract <script> blocks from sanitized HTML so commented scripts are excluded.
                for body, _off in _iter_script_blocks(sanitized):
                    if body.strip():
                        script_corpus_parts.append(body)
            else:
                script_corpus_parts.append(text)

            cleaned_script_blocks = [
                _unescape_js_literals_bounded(_strip_js_comments(part))
                for part in script_corpus_parts
                if part
            ]
            js_clean = "\n".join(cleaned_script_blocks)
            js_low = js_clean.lower() if js_clean else ""

            # Single-pass C-prefiltered JS trampoline scan (shared by doc_isolated & stage (c)).
            js_apk_http: list[tuple[str, int]] = []
            js_apk_rel: list[str] = []
            js_apk_redirect = False
            js_itms: list[str] = []
            js_ios_http: list[tuple[str, int]] = []
            js_ios_rel: list[str] = []
            if js_clean:
                has_apk_tok = ".apk" in js_low
                has_ios_ext = (
                    ".mobileconfig" in js_low or ".plist" in js_low or ".ipa" in js_low
                )
                if (has_apk_tok or has_ios_ext) and "http" in js_low:
                    for m in _WEB_URL_TOKEN_RE.finditer(js_clean):
                        raw_tok = m.group(0)
                        tok_low = raw_tok.lower()
                        if not (
                            (has_apk_tok and ".apk" in tok_low)
                            or (
                                has_ios_ext
                                and (
                                    ".mobileconfig" in tok_low
                                    or ".ipa" in tok_low
                                    or ".plist" in tok_low
                                )
                            )
                        ):
                            continue
                        ext = _href_extension(raw_tok)
                        if ext == ".apk":
                            safe = _sanitize_extracted_ref(raw_tok, allow_itms=False)
                            if safe:
                                js_apk_http.append((safe, m.start()))
                        elif ext in (".mobileconfig", ".ipa", ".plist"):
                            safe = _sanitize_extracted_ref(raw_tok, allow_itms=False)
                            if safe:
                                js_ios_http.append((safe, m.start()))
                if has_apk_tok:
                    for m in _APK_RELATIVE_RE.finditer(js_clean):
                        safe = _sanitize_extracted_ref(m.group(2), allow_itms=False)
                        if safe:
                            js_apk_rel.append(safe)
                if has_apk_tok or "/download/apk" in js_low:
                    js_apk_redirect = _APK_JS_REDIRECT_RE.search(js_clean) is not None
                if "itms-services://" in js_low:
                    for m in _ITMS_SERVICES_RE.finditer(js_clean):
                        safe = _sanitize_extracted_ref(m.group(0), allow_itms=True)
                        if safe:
                            js_itms.append(safe)
                if has_ios_ext:
                    for m in _IOS_RELATIVE_QUOTED_RE.finditer(js_clean):
                        safe = _sanitize_extracted_ref(m.group(2), allow_itms=False)
                        if safe:
                            js_ios_rel.append(safe)

            has_dom_downloads = bool(dom_res and (dom_res.apk_hrefs or dom_res.ios_hrefs))
            has_js_downloads = bool(
                js_apk_http
                or js_apk_rel
                or js_apk_redirect
                or js_itms
                or js_ios_http
                or js_ios_rel
            )
            doc_isolated = bool(
                dom_res is not None
                and (
                    dom_res.code_block_count >= 2
                    or (dom_res.has_article_tag and dom_res.code_block_count >= 1)
                )
                and not has_dom_downloads
                and not has_js_downloads
                and not dom_res.has_business_input
            )
            if doc_isolated:
                doc_boilerplate_isolated_files += 1
                continue

            visible_text = dom_res.visible_text if dom_res is not None else ""

            # --- (a) Anti-intercept guidance ---
            file_anti = False
            for label, pat in _ANTI_INTERCEPT_DIRECT_PATTERNS:
                if pat.search(visible_text):
                    anti_text_hits.add(label)
                    file_anti = True
            has_risk_context = bool(_RISK_WARNING_CONTEXT_RE.search(visible_text))
            if _CONTINUE_INSTALL_RE.search(visible_text) and has_risk_context:
                anti_text_hits.add("continue_install_despite_risk")
                file_anti = True
            if _UNKNOWN_SOURCE_TOGGLE_RE.search(visible_text) and has_risk_context:
                anti_text_hits.add("unknown_source_with_risk_bypass")
                file_anti = True
            if (
                dom_res is not None
                and len(dom_res.tutorial_images) >= 2
                and any(_EVASION_IMAGE_TOKEN_RE.search(tok) for tok in dom_res.tutorial_images)
            ):
                for img_lbl in dom_res.tutorial_images:
                    if img_lbl not in anti_img_hits and len(anti_img_hits) < 16:
                        anti_img_hits.append(img_lbl)
                file_anti = True
            if file_anti:
                _add_loc(anti_locs, path)

            # --- (b) Clipboard invite / channel attribution bridge ---
            file_clip_apis: set[str] = set()
            file_attr_markers: set[str] = set()
            file_clip_coupled = False
            for block in cleaned_script_blocks:
                for api_name, pat in _CLIPBOARD_API_PATTERNS:
                    for cm in pat.finditer(block):
                        file_clip_apis.add(api_name)
                        if api_name == "navigator_clipboard_write":
                            arg_m = _CLIP_LITERAL_ARG_RE.match(block, cm.end())
                            if arg_m is not None:
                                arg_lit = arg_m.group(2).strip()
                                if _is_checksum_only(arg_lit):
                                    continue
                                if _INVITE_CODE_COMPACT_RE.fullmatch(arg_lit):
                                    file_attr_markers.add("invite_or_channel_token")
                                    file_clip_coupled = True
                        win_start = max(0, cm.start() - _CLIPBOARD_LOCAL_WINDOW)
                        win_end = min(len(block), cm.end() + _CLIPBOARD_LOCAL_WINDOW)
                        window = block[win_start:win_end]
                        if "fromCharCode" in window or "atob" in window:
                            local_decodes, _ = _extract_js_call_decodes(window, 8192)
                            if local_decodes:
                                window = window + "\n" + "\n".join(local_decodes)
                        win_has_url_param = bool(_URL_PARAM_EXTRACT_RE.search(window))
                        win_has_attr_tok = bool(_ATTRIBUTION_TOKEN_RE.search(window))
                        win_has_dl = bool(_DOWNLOAD_COUPLE_RE.search(window))
                        if win_has_url_param:
                            file_attr_markers.add("url_param_extract")
                        if win_has_attr_tok:
                            file_attr_markers.add("invite_or_channel_token")
                        if win_has_dl:
                            file_attr_markers.add("download_coupled")
                        if win_has_attr_tok or (win_has_url_param and win_has_dl):
                            file_clip_coupled = True

            if dom_res is not None and dom_res.data_clipboard_count > 0:
                file_clip_apis.add("data_clipboard_attr")
                if any(_is_clipboard_attribution(val) for val in dom_res.data_clipboard_attr_values):
                    file_attr_markers.add("invite_or_channel_token")
                    file_clip_coupled = True

            if file_clip_apis:
                clip_apis.update(file_clip_apis)
                clip_attr_markers.update(file_attr_markers)
                _add_loc(clip_locs, path)
                if file_clip_coupled:
                    clip_coupled = True

            # --- (c) Dual-platform sideload trampoline ---
            file_trampoline = False
            if dom_res is not None:
                for safe_href in dom_res.apk_hrefs:
                    android_apk_trigger = True
                    file_trampoline = True
                    _add_url(apk_urls, safe_href)
                    if safe_href.startswith(("http://", "https://")):
                        _add_endpoint(collector, safe_href, path, f"href={safe_href}")
                for safe_href in dom_res.ios_hrefs:
                    ios_ota_or_mobileconfig = True
                    file_trampoline = True
                    _add_url(ios_urls, safe_href)
                    if safe_href.startswith(("http://", "https://")):
                        _add_endpoint(collector, safe_href, path, f"href={safe_href}")

            if js_clean:
                for safe, offset in js_apk_http:
                    android_apk_trigger = True
                    file_trampoline = True
                    _add_url(apk_urls, safe)
                    _add_endpoint(collector, safe, path, safe, offset)
                for safe in js_apk_rel:
                    android_apk_trigger = True
                    file_trampoline = True
                    _add_url(apk_urls, safe)
                if js_apk_redirect:
                    android_apk_trigger = True
                    file_trampoline = True
                for safe in js_itms:
                    ios_ota_or_mobileconfig = True
                    file_trampoline = True
                    _add_url(ios_urls, safe)
                for safe, offset in js_ios_http:
                    ios_ota_or_mobileconfig = True
                    file_trampoline = True
                    _add_url(ios_urls, safe)
                    _add_endpoint(collector, safe, path, safe, offset)
                for safe in js_ios_rel:
                    ios_ota_or_mobileconfig = True
                    file_trampoline = True
                    _add_url(ios_urls, safe)
                if "sha256" in js_low:
                    for m in _DECLARED_SHA256_RE.finditer(js_clean):
                        if len(declared_sha256s) < 16:
                            declared_sha256s.add(m.group(1).lower())
                if "package" in js_low or "application" in js_low:
                    for m in _DECLARED_PKG_RE.finditer(js_clean):
                        if len(declared_pkgs) < 16:
                            declared_pkgs.add(m.group(1))

            if _IOS_TRUST_GUIDE_A_RE.search(visible_text) and _IOS_TRUST_GUIDE_B_RE.search(
                visible_text
            ):
                ios_trust_guide = True
                file_trampoline = True
            if file_trampoline:
                _add_loc(trampoline_locs, path)

            # --- (d) Visible business DOM topology ---
            file_biz = False
            if dom_res is not None:
                for fctx in dom_res.forms:
                    if fctx.has_invite and (fctx.has_password or fctx.has_account or fctx.has_usdt):
                        invite_only_auth_form = True
                        matched_tuples.add("invite_only_auth_form")
                        file_biz = True
                    if (
                        fctx.has_withdraw_pin
                        or (
                            fctx.has_bank_card
                            and (fctx.has_password or fctx.has_account or fctx.has_cashier_hint)
                        )
                        or fctx.has_usdt
                        or (fctx.has_cashier_hint and fctx.input_count >= 2)
                    ):
                        fund_cashier_topology = True
                        matched_tuples.add("fund_cashier_form")
                        file_biz = True
                if dom_res.has_live_support_dom or _LIVE_SUPPORT_RE.search(visible_text):
                    live_support_widget = True
                    matched_tuples.add("live_support_widget")
                    file_biz = True
                if dom_res.has_trading_dom or (
                    _TRADING_TASK_RE.search(visible_text) and dom_res.has_business_input
                ):
                    trading_task_widget = True
                    matched_tuples.add("trading_task_widget")
                    file_biz = True
                if _CASHIER_CHANNEL_RE.search(visible_text) and (
                    _USDT_INPUT_RE.search(visible_text) or _WITHDRAW_PIN_RE.search(visible_text)
                ):
                    fund_cashier_topology = True
                    matched_tuples.add("cashier_usdt_panel")
                    file_biz = True
            if file_biz:
                _add_loc(biz_locs, path)

        if dom_parse_failures:
            prev_failed = int(result.meta.get("web_sideload_surface_read_failed", 0))
            result.meta["web_sideload_surface_read_failed"] = prev_failed + dom_parse_failures

        dual_platform_cooccurrence = android_apk_trigger and (
            ios_ota_or_mobileconfig or ios_trust_guide
        )
        anti_detected = bool(anti_text_hits or anti_img_hits)
        clip_detected = bool(clip_apis)
        biz_detected = bool(
            invite_only_auth_form
            or fund_cashier_topology
            or trading_task_widget
        )

        surface: dict[str, Any] = {
            "scanned_files": scanned_files,
            "doc_boilerplate_isolated_files": doc_boilerplate_isolated_files,
            "parse_gaps": sorted(set(parse_gaps)),
            "anti_intercept": {
                "detected": anti_detected,
                "text_hits": sorted(anti_text_hits),
                "tutorial_image_hits": anti_img_hits,
                "evidence_locations": anti_locs,
            },
            "clipboard_bridge": {
                "detected": clip_detected,
                "coupled_attribution": clip_coupled,
                "write_apis": sorted(clip_apis),
                "attribution_markers": sorted(clip_attr_markers),
                "evidence_locations": clip_locs,
            },
            "dual_platform_trampoline": {
                "android_apk_trigger": android_apk_trigger,
                "ios_ota_or_mobileconfig": ios_ota_or_mobileconfig,
                "ios_enterprise_trust_guide": ios_trust_guide,
                "dual_platform_cooccurrence": dual_platform_cooccurrence,
                "apk_urls": apk_urls,
                "ios_urls": ios_urls,
                "declared_apk_sha256s": sorted(declared_sha256s),
                "declared_package_names": sorted(declared_pkgs),
                "evidence_locations": trampoline_locs,
            },
            "business_dom_topology": {
                "invite_only_auth_form": invite_only_auth_form,
                "fund_cashier_topology": fund_cashier_topology,
                "live_support_widget": live_support_widget,
                "trading_task_widget": trading_task_widget,
                "matched_tuples": sorted(matched_tuples),
                "evidence_locations": biz_locs,
            },
        }
        result.meta["web_sideload_surface"] = surface
        result.endpoints.extend(collector.endpoints({"url": 0, "domain": 1, "ip": 2}))

        if anti_detected:
            anti_summary = ",".join(sorted(anti_text_hits)) or f"tutorial_images={len(anti_img_hits)}"
            ev = [_web_ref(loc, anti_summary, None) for loc in anti_locs[:4]]
            result.findings.append(
                Finding(
                    id="WEB-SIDELOAD-ANTI-INTERCEPT",
                    title="落地页含侧载防拦截绕过引导面",
                    severity=Severity.MEDIUM,
                    category="web_sideload",
                    description=(
                        f"静态页面命中防拦截安装引导特征（文案={sorted(anti_text_hits)}，"
                        f"步骤图={len(anti_img_hits)} 张），需结合 APK 壳包能力与归属等级联动评估。"
                    ),
                    recommendation="与落地 APK 交叉校验下载哈希或独占注册域后综合研判。",
                    evidences=ev,
                )
            )
        if clip_coupled:
            ev = [_web_ref(loc, ",".join(sorted(clip_apis)), None) for loc in clip_locs[:4]]
            result.findings.append(
                Finding(
                    id="WEB-SIDELOAD-CLIPBOARD-BRIDGE",
                    title="落地页含下载/渠道耦合型剪贴板写入面",
                    severity=Severity.MEDIUM,
                    category="web_sideload",
                    description=(
                        f"静态脚本/DOM 命中剪贴板写入接口（{sorted(clip_apis)}）并与渠道参数或下载动作耦合"
                        f"（{sorted(clip_attr_markers)}）。"
                    ),
                    recommendation="核对剪贴板写入内容与 APK 启动期读取剪贴板行为的对应关系。",
                    evidences=ev,
                )
            )
        if dual_platform_cooccurrence:
            ev = [_web_ref(loc, "android_apk+ios_ota_or_trust", None) for loc in trampoline_locs[:4]]
            result.findings.append(
                Finding(
                    id="WEB-SIDELOAD-DUAL-PLATFORM",
                    title="落地页含 Android 与 iOS 双端侧载分发跳板面",
                    severity=Severity.MEDIUM,
                    category="web_sideload",
                    description=(
                        f"页面同时出现 Android APK 下载触发（{len(apk_urls)} 处）与 iOS OTA/描述文件或企业信任指引"
                        f"（ios_ota={ios_ota_or_mobileconfig}，trust_guide={ios_trust_guide}）。"
                    ),
                    recommendation="结合双端分发域名及对应安装包签名证书核实分发主体。",
                    evidences=ev,
                )
            )
        if biz_detected:
            ev = [_web_ref(loc, ",".join(sorted(matched_tuples)), None) for loc in biz_locs[:4]]
            result.findings.append(
                Finding(
                    id="WEB-SIDELOAD-BUSINESS-DOM",
                    title="落地页含高敏业务交互 DOM 拓扑面",
                    severity=Severity.MEDIUM,
                    category="web_sideload",
                    description=(
                        f"页面可见表单/挂件命中业务拓扑组合：{sorted(matched_tuples)}。"
                    ),
                    recommendation="与关联 APK 及收银/通联域名做双平面联动评估。",
                    evidences=ev,
                )
            )

        return result

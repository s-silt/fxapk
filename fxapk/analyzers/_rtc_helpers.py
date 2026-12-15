"""Pure-stdlib parsing and validation helpers for ``rtc_screen_share``."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from urllib.parse import urlsplit

MAX_ICE_HOSTS, MAX_TURN_CREDS, MAX_EVIDENCE_REFS, LOCAL_WIN = 256, 256, 8, 512
ICE_SCHEMES, TURN_SCHEMES = frozenset({"stun", "stuns", "turn", "turns"}), frozenset({"turn", "turns"})
ENV_EXTS, _YAML_EXTS = (".env", ".properties", ".ini", ".cfg", ".conf"), (".yaml", ".yml")
_STRUCTURED_EXTS, _SCAN_EXTS = (".xml", *_YAML_EXTS, *ENV_EXTS), (".xml", ".txt", *_YAML_EXTS, *ENV_EXTS)
_ICE_STRICT_HINT_RE = re.compile(r"""(?i)["'`](?:stuns?|turns?):|(?:stuns?|turns?)://""")
BAD_HEX = ("0123456789", "abcdef012", "123456789", "deadbeef", "cafebabe", "feedface", "baadf00d")
_TURN_KEYS = r"username|credential|password|turn_username|turnUsername|turn_credential|turnCredential|turn_password|turnPassword"

ICE_URI_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(?P<scheme>stuns?|turns?):(?P<slashes>//)?(?:(?P<user>[A-Za-z0-9._~%+-]{1,64}):(?P<pass>[^\s"'`<>@]{1,128})@)?"""
    r"""(?P<host>\[[0-9a-fA-F:]{2,45}\]|\d{1,3}(?:\.\d{1,3}){3}|(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,16}(?:xn--[A-Za-z0-9](?:[A-Za-z0-9-]{0,57}[A-Za-z0-9])?|[A-Za-z]{2,24}))"""
    r"""(?::(?P<port>\d{1,5}))?(?![A-Za-z0-9_.:-])(?:\?transport=(?:udp|tcp))?"""
)
ICE_OBJ_RE = re.compile(r"\{[^{}]{8,1024}\}")
ICE_FIELD_RE = re.compile(rf"""(?i)(?<![A-Za-z0-9_])["']?(?P<k>{_TURN_KEYS})["']?\s*[:=]\s*(?P<q>["'`])(?P<v>[^"'`\r\n]{{1,128}})(?P=q)(?=\s*(?:[,}}\r\n;]|$))""")
_ENV_FIELD_RE = re.compile(rf"""(?im)^[ \t]*(?:export[ \t]+)?(?P<k>{_TURN_KEYS})[ \t]*[:=][ \t]*(?:(?P<q>["'`])(?P<qv>[^"'`\r\n]{{1,128}})(?P=q)|(?P<uv>[^\s#"'`\r\n]{{1,128}}))[ \t]*(?:[#;][^\r\n]*)?\r?$""")
_PROP_FIELD_RE = re.compile(rf"""(?im)^[ \t]*(?P<k>{_TURN_KEYS})[ \t]*[:=][ \t]*(?:(?P<q>["'`])(?P<qv>[^"'`\r\n]{{1,128}})(?P=q)|(?P<uv>[^\s"'`\r\n](?:[^"'`\r\n]{{0,126}}[^\s"'`\r\n])?))[ \t]*\r?$""")
_ENV_DYN_RE = re.compile(r"\$|%[^%\s]+%")
ICE_BUILDER_RE = re.compile(
    r"""(?i)IceServer(?:\.builder)?\s*\(\s*["'](?P<uri>turns?:[^"'\r\n]{4,256})["']"""
    r"""(?:[^;]{0,240}?setUsername\s*\(\s*["'](?P<u1>[^"'\r\n]{1,128})["']\s*\)"""
    r"""[^;]{0,240}?setPassword\s*\(\s*["'](?P<p1>[^"'\r\n]{1,128})["']\s*\)"""
    r"""|\s*,\s*["'](?P<u2>[^"'\r\n]{1,128})["']\s*,\s*["'](?P<p2>[^"'\r\n]{1,128})["']\s*\))"""
)
AGORA_CALL_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(?:"""
    r"""RtcEngine\.create\s*\(\s*[^(),\s](?:[^(),]{0,62}[^(),\s])?(?:\(\))?\s*,\s*"""
    r"""(?P<q1>["'])(?P<v1>[0-9a-fA-F]{32})(?P=q1)\s*(?:,|\))"""
    r"""|agoraClient\.(?:init|join)\s*\(\s*(?P<q2>["'])(?P<v2>[0-9a-fA-F]{32})(?P=q2)\s*(?:,|\)))"""
)
ZEGO_CALL_RE = re.compile(r"""(?i)(?:ZegoEngineProfile|ZegoExpressEngine)\s*\([^()]{0,160}?(?P<id>[1-9]\d{7,11})(?:\s*,\s*["'](?P<sign>[0-9a-fA-F]{64})["'])?""")
XML_STR_RE = re.compile(r"""<string[ \t]{1,8}(?:[^<>]{0,128}?[ \t])?name[ \t]{0,8}=[ \t]{0,8}["']([^"'<>]{1,96})["'][^<>]{0,128}>([^<]{1,256})</string>""", re.IGNORECASE)
ADB_PAIR_RE, MD5_HINT_RE = re.compile(r"\badb\s+pair\b", re.IGNORECASE), re.compile(r"(?i)(?:md5|sha1|sha256|hash|digest|checksum|etag|nonce|trace|uuid|commit|revision)")
TS_KEY_HINT_RE = re.compile(r"""(?i)(?:created_?at|updated_?at|deleted_?at|timestamp|expire[sd]?_?at|last_?seen|mtime|ctime|atime|epoch|build_?time|create_?time|update_?time|expire_?time|time_?stamp|date|\btime\b)["']?\s*[:=]\s*["']?$""")
KEY_PREFIX_RE = re.compile(r"""(?<![A-Za-z0-9_])(?P<k>[A-Za-z0-9_][A-Za-z0-9_.-]{0,63})["'`]?\s*[:=]\s*["'`]?$""")
_YAML_PREFIX_RE = re.compile(r"^[ \t]*(?:[-*]?[ \t]*[A-Za-z0-9_.-]{1,64}[ \t]*:[ \t]*|-[ \t]+)$")
_ENV_PREFIX_RE = re.compile(r"^[ \t]*(?:export[ \t]+)?[A-Za-z0-9_.-]{1,64}[ \t]*[:=][ \t]*$")
_DNS_LABEL_RE, _TLD_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"), re.compile(r"^(?:[a-z]{2,24}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$")
_PRIVATE_SUFFIXES, _LOOPBACK_HOSTS = (".localhost", ".local", ".lan", ".internal"), frozenset({"localhost", "localhost.localdomain", "::1"})


def valid_hex(val: str) -> bool:
    low = val.lower()
    if low == "d41d8cd98f00b204e9800998ecf8427e" or len(set(low)) < 4 or any(t in low for t in BAD_HEX):
        return False
    return not any(len(low) % sz == 0 and low == low[:sz] * (len(low) // sz) for sz in (1, 2, 4, 8, 16) if sz < len(low))


def trimmed_bounds(text: str) -> tuple[int, int]:
    lo, hi = 0, len(text)
    while lo < hi and text[lo].isspace():
        lo += 1
    while hi > lo and text[hi - 1].isspace():
        hi -= 1
    return lo, hi


def _line_prefix_bounded(text: str, start: int, limit: int = 128) -> str | None:
    ws = max(0, start - limit)
    nl = text.rfind("\n", ws, start)
    return None if (nl == -1 and ws > 0) else text[0 if nl == -1 else nl + 1 : start]


def has_local_ctx(text: str, start: int, end: int, markers: tuple[str, ...], *, whole_cfg: bool = False, ci: bool = False) -> bool:
    """Check context markers within a bounded window; lowercase full text only when eligible."""
    if not (text and markers):
        return False
    win = text[max(0, start - LOCAL_WIN) : min(len(text), end + LOCAL_WIN)]
    hay, ms = (win.lower(), tuple(m.lower() for m in markers)) if ci else (win, markers)
    if any(m in hay for m in ms):
        return True
    if whole_cfg and len(text) <= 4096:
        full = text.lower() if ci else text
        return any(m in full for m in ms)
    return False


def has_unrelated_key_prefix(text: str, start: int, allowed_keys: frozenset[str]) -> bool:
    prefix = text[max(0, start - 48) : start]
    if TS_KEY_HINT_RE.search(prefix):
        return True
    if (match := KEY_PREFIX_RE.search(prefix)) is None:
        return False
    key = match.group("k").lower()
    return key not in allowed_keys and key.rsplit(".", 1)[-1] not in allowed_keys


def _is_standalone_line(text: str, start: int, end: int) -> bool:
    if (lp := _line_prefix_bounded(text, start)) is None or lp.strip(" \t"):
        return False
    tail = text[end : min(len(text), end + 64)].lstrip(" \t")
    return (not tail and len(text) - end <= 64) or tail.startswith(("\r", "\n"))


def has_ice_uri_context(text: str, match: re.Match[str], src: str, loc: str, bounds: tuple[int, int] | None = None) -> bool:
    """Require genuine O(1) URI context so JS object keys like ``{turn:cfg.url}`` are rejected."""
    start, end = match.span()
    if match.group("slashes"):
        return True
    n = len(text)
    if start > 0 and text[start - 1] in "\"'`" and end < n and text[end] in (text[start - 1], "?"):
        return True
    b_lo, b_hi = bounds if bounds is not None else trimmed_bounds(text)
    if start == b_lo and end == b_hi:
        return True
    low_loc = loc.lower()
    if (src == "native" or low_loc.endswith(".txt")) and _is_standalone_line(text, start, end):
        return True
    if not low_loc.endswith(_STRUCTURED_EXTS):
        return False
    if low_loc.endswith(".xml"):
        return text[max(0, start - 64) : start].rstrip().endswith(">") and text[end : min(n, end + 64)].lstrip().startswith("<")
    if low_loc.endswith(_YAML_EXTS) and (end == n or text[end] in "\r\n \t#,"):
        return (lp := _line_prefix_bounded(text, start)) is not None and _YAML_PREFIX_RE.fullmatch(lp) is not None
    if low_loc.endswith(ENV_EXTS) and (end == n or text[end] in "\r\n \t#;"):
        return (lp := _line_prefix_bounded(text, start)) is not None and _ENV_PREFIX_RE.fullmatch(lp) is not None
    return False


def iter_ice_uris(text: str, src: str, loc: str) -> Iterator[re.Match[str]]:
    bounds = trimmed_bounds(text)
    if src in ("resource", "web") and not loc.lower().endswith(_SCAN_EXTS) and bounds[1] - bounds[0] > 512:
        for hm in _ICE_STRICT_HINT_RE.finditer(text):
            pos = hm.start() + (1 if text[hm.start()] in "\"'`" else 0)
            if (m := ICE_URI_RE.match(text, pos)) is not None and has_ice_uri_context(text, m, src, loc, bounds):
                yield m
        return
    yield from (m for m in ICE_URI_RE.finditer(text) if has_ice_uri_context(text, m, src, loc, bounds))


def valid_ice_domain(host: str) -> bool:
    if not host or len(host) > 253 or "." not in host:
        return False
    labels = host.split(".")
    return all(_DNS_LABEL_RE.fullmatch(lbl) for lbl in labels) and _TLD_RE.fullmatch(labels[-1]) is not None


def _ip_non_routable(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(not ip.is_global or ip.is_multicast or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified)


def parse_ice_host(raw_host: str) -> tuple[str, str, bool] | None:
    """Parse IPv4, bracketed IPv6, or ASCII/punycode domain into ``(host, kind, is_private)``."""
    if not (cleaned := raw_host.strip("[]").strip().rstrip(".").lower()) or "%" in cleaned:
        return None
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        if cleaned in ("localhost", "localhost.localdomain"):
            return cleaned, "domain", True
        return (cleaned, "domain", cleaned.endswith(_PRIVATE_SUFFIXES)) if valid_ice_domain(cleaned) else None
    return None if ip_obj.is_unspecified else (ip_obj.compressed, "ip", _ip_non_routable(ip_obj))


def is_loopback_host(host: str) -> bool:
    if (cleaned := host.strip("[]").strip().rstrip(".").lower()) in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def is_non_routable_host(host: str) -> bool:
    if not (cleaned := host.strip("[]").strip().rstrip(".").lower()):
        return False
    if cleaned in _LOOPBACK_HOSTS or cleaned.endswith(_PRIVATE_SUFFIXES):
        return True
    try:
        return _ip_non_routable(ipaddress.ip_address(cleaned))
    except ValueError:
        return False


def parse_port(port_s: str | None) -> int | None:
    return int(port_s) if port_s and port_s.isascii() and port_s.isdigit() and 1 <= int(port_s) <= 65535 else None


def url_port_str(url: str) -> str | None:
    try:
        return None if (port := urlsplit(url).port) is None else str(port)
    except ValueError:
        return None


def resolve_meta_value(val_attr: str | None, res_attr: str | None, arsc: object) -> str | None:
    is_res = bool(res_attr is not None and (val_attr is None or not val_attr.strip()))
    if not (raw := ((res_attr or "") if is_res else (val_attr or "")).strip()):
        return None
    resolver = getattr(arsc, "resolve_reference", None)
    if raw.startswith("@") or is_res:
        resolved = resolver(raw, allow_bare_decimal_typed=bool(res_attr and not val_attr)) if callable(resolver) else None
        return resolved.strip() if isinstance(resolved, str) and resolved.strip() else None
    if callable(resolver) and raw.isascii() and raw.isdigit() and isinstance(resolved := resolver(raw, allow_bare_decimal_typed=False), str) and resolved.strip():
        return resolved.strip()
    return raw


def turn_pair(text: str, *, prefixed: bool = False, allow_unquoted: bool = False, strip_comments: bool = True) -> tuple[str, str]:
    """Extract a literal TURN ``(username, credential)`` pair (last assignment wins; rejects dynamic values)."""
    pat, fields = (_ENV_FIELD_RE if strip_comments else _PROP_FIELD_RE) if allow_unquoted else ICE_FIELD_RE, dict[str, str]()
    for m in pat.finditer(text):
        gd = m.groupdict()
        qv, uv = gd.get("qv" if allow_unquoted else "v"), gd.get("uv")
        val = (qv if qv is not None else (uv or "")).strip()
        fields[m.group("k").lower()] = "" if ((uv is not None and _ENV_DYN_RE.search(val)) or "${" in val) else val
    uk = ("turn_username", "turnusername") if prefixed else ("username", "turn_username", "turnusername")
    ck = ("turn_credential", "turncredential", "turn_password", "turnpassword") if prefixed else ("credential", "password", "turn_credential", "turncredential", "turn_password", "turnpassword")
    user, cred = next((fields[k] for k in uk if fields.get(k)), ""), next((fields[k] for k in ck if fields.get(k)), "")
    return (user, cred) if user and cred else ("", "")

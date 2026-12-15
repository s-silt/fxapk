"""Pure-stdlib parsing and validation helpers for ``rtc_screen_share``."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

MAX_ICE_HOSTS, MAX_TURN_CREDS, MAX_EVIDENCE_REFS, LOCAL_WIN = 256, 256, 8, 512
ICE_SCHEMES = frozenset({"stun", "stuns", "turn", "turns"})
TURN_SCHEMES = frozenset({"turn", "turns"})
ENV_EXTS = (".env", ".properties", ".ini", ".cfg", ".conf")
BAD_HEX = ("0123456789", "abcdef012", "123456789", "deadbeef", "cafebabe", "feedface", "baadf00d")

ICE_URI_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(?P<scheme>stuns?|turns?):(?P<slashes>//)?"""
    r"""(?:(?P<user>[A-Za-z0-9._~%+-]{1,64}):(?P<pass>[^\s"'`<>@]{1,128})@)?"""
    r"""(?P<host>\[[0-9a-fA-F:]{2,45}\]|\d{1,3}(?:\.\d{1,3}){3}|"""
    r"""(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,16}"""
    r"""(?:xn--[A-Za-z0-9](?:[A-Za-z0-9-]{0,57}[A-Za-z0-9])?|[A-Za-z]{2,24}))"""
    r"""(?::(?P<port>\d{1,5}))?(?![A-Za-z0-9_.:-])(?:\?transport=(?:udp|tcp))?"""
)
ICE_OBJ_RE = re.compile(r"\{[^{}]{8,1024}\}")
ICE_FIELD_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])["']?(?P<k>username|credential|password|turn_username|turnUsername|"""
    r"""turn_credential|turnCredential|turn_password|turnPassword)["']?\s*[:=]\s*"""
    r"""(?P<q>["'`])(?P<v>[^"'`\r\n]{1,128})(?P=q)(?=\s*(?:[,}\r\n;]|$))"""
)
ICE_BUILDER_RE = re.compile(
    r"""(?i)IceServer(?:\.builder)?\s*\(\s*["'](?P<uri>turns?:[^"'\r\n]{4,256})["']"""
    r"""(?:[^;]{0,240}?setUsername\s*\(\s*["'](?P<u1>[^"'\r\n]{1,128})["']\s*\)"""
    r"""[^;]{0,240}?setPassword\s*\(\s*["'](?P<p1>[^"'\r\n]{1,128})["']\s*\)"""
    r"""|\s*,\s*["'](?P<u2>[^"'\r\n]{1,128})["']\s*,\s*["'](?P<p2>[^"'\r\n]{1,128})["']\s*\))"""
)
AGORA_CALL_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(?:"""
    r"""RtcEngine\.create\s*\(\s*[^(),]{1,64}(?:\(\))?\s*,\s*"""
    r"""(?P<q1>["'])(?P<v1>[0-9a-fA-F]{32})(?P=q1)\s*(?:,|\))"""
    r"""|agoraClient\.(?:init|join)\s*\(\s*"""
    r"""(?P<q2>["'])(?P<v2>[0-9a-fA-F]{32})(?P=q2)\s*(?:,|\)))"""
)
ZEGO_CALL_RE = re.compile(
    r"""(?i)(?:ZegoEngineProfile|ZegoExpressEngine)\s*\([^()]{0,160}?"""
    r"""(?P<id>[1-9]\d{7,11})(?:\s*,\s*["'](?P<sign>[0-9a-fA-F]{64})["'])?"""
)
XML_STR_RE = re.compile(
    r"""<string[ \t]{1,8}(?:[^<>]{0,128}?[ \t])?name[ \t]{0,8}=[ \t]{0,8}"""
    r"""["']([^"'<>]{1,96})["'][^<>]{0,128}>([^<]{1,256})</string>""",
    re.IGNORECASE,
)
ADB_PAIR_RE = re.compile(r"\badb\s+pair\b", re.IGNORECASE)
MD5_HINT_RE = re.compile(r"(?i)(?:md5|sha1|sha256|hash|digest|checksum|etag|nonce|trace|uuid|commit|revision)")
TS_KEY_HINT_RE = re.compile(r"""(?i)(?:created_?at|updated_?at|deleted_?at|timestamp|expire[sd]?_?at|last_?seen|mtime|ctime|atime|epoch|build_?time|create_?time|update_?time|expire_?time|time_?stamp|date|\btime\b)["']?\s*[:=]\s*["']?$""")
KEY_PREFIX_RE = re.compile(r"""(?<![A-Za-z0-9_])(?P<k>[A-Za-z0-9_][A-Za-z0-9_.-]{0,63})["'`]?\s*[:=]\s*["'`]?$""")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,24}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$")
_PRIVATE_SUFFIXES = (".localhost", ".local", ".lan", ".internal")
_LOOPBACK_HOSTS = frozenset({"localhost", "localhost.localdomain", "::1"})


def valid_hex(val: str) -> bool:
    """Reject empty-MD5, low-entropy, sequential, and periodic placeholder hex strings."""
    low = val.lower()
    if low == "d41d8cd98f00b204e9800998ecf8427e" or len(set(low)) < 4 or any(t in low for t in BAD_HEX):
        return False
    return not any(
        len(low) % sz == 0 and low == low[:sz] * (len(low) // sz) for sz in (1, 2, 4, 8, 16) if sz < len(low)
    )


def has_local_ctx(
    text: str, start: int, end: int, markers: tuple[str, ...], *, whole_cfg: bool = False, ci: bool = False
) -> bool:
    """Check context markers within a bounded window; lowercase full text only when eligible."""
    if not (text and markers):
        return False
    win = text[max(0, start - LOCAL_WIN) : min(len(text), end + LOCAL_WIN)]
    hay = win.lower() if ci else win
    ms = tuple(m.lower() for m in markers) if ci else markers
    if any(m in hay for m in ms):
        return True
    if whole_cfg and len(text) <= 4096:
        full = text.lower() if ci else text
        return any(m in full for m in ms)
    return False


def has_unrelated_key_prefix(text: str, start: int, allowed_keys: frozenset[str]) -> bool:
    """Return True when a bare TRTC number is bound to a timestamp or unrelated key name."""
    prefix = text[max(0, start - 48) : start]
    if TS_KEY_HINT_RE.search(prefix):
        return True
    match = KEY_PREFIX_RE.search(prefix)
    if match is None:
        return False
    key = match.group("k").lower()
    return key not in allowed_keys and key.rsplit(".", 1)[-1] not in allowed_keys


def has_ice_uri_context(text: str, match: re.Match[str], src: str, loc: str) -> bool:
    """Require genuine URI context so JS object keys like ``{turn:cfg.url}`` are rejected."""
    start, end = match.span()
    if match.group("slashes"):
        return True
    if start > 0 and text[start - 1] in "\"'`" and end < len(text) and text[end] in (text[start - 1], "?"):
        return True
    if not text[:start].strip() and not text[end:].strip():
        return True
    if src == "native":
        ls = text.rfind("\n", 0, start) + 1
        le = text.find("\n", end)
        if start == ls and end == (len(text) if le == -1 else le):
            return True
    if loc.lower().endswith(ENV_EXTS) and start > 0 and text[start - 1] == "=":
        return end == len(text) or text[end] in "\r\n \t#"
    return False


def valid_ice_domain(host: str) -> bool:
    """Validate an ASCII hostname including punycode TLDs."""
    if not host or len(host) > 253 or "." not in host:
        return False
    labels = host.split(".")
    return all(_DNS_LABEL_RE.fullmatch(lbl) for lbl in labels) and _TLD_RE.fullmatch(labels[-1]) is not None


def parse_ice_host(raw_host: str) -> tuple[str, str, bool] | None:
    """Parse IPv4, bracketed IPv6, or ASCII/punycode domain into ``(host, kind, is_private)``."""
    cleaned = raw_host.strip("[]").strip().rstrip(".").lower()
    if not cleaned or "%" in cleaned:
        return None
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        if cleaned in ("localhost", "localhost.localdomain"):
            return cleaned, "domain", True
        if valid_ice_domain(cleaned):
            return cleaned, "domain", cleaned.endswith(_PRIVATE_SUFFIXES)
        return None
    return None if ip_obj.is_unspecified else (ip_obj.compressed, "ip", not ip_obj.is_global)


def is_loopback_host(host: str) -> bool:
    """Return True for localhost aliases and IPv4/IPv6 loopback addresses."""
    cleaned = host.strip("[]").strip().rstrip(".").lower()
    if cleaned in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def is_non_routable_host(host: str) -> bool:
    """Return True for localhost, private domain suffixes, or non-global IP literals."""
    cleaned = host.strip("[]").strip().rstrip(".").lower()
    if not cleaned:
        return False
    if cleaned in _LOOPBACK_HOSTS or cleaned.endswith(_PRIVATE_SUFFIXES):
        return True
    try:
        return not ipaddress.ip_address(cleaned).is_global
    except ValueError:
        return False


def parse_port(port_s: str | None) -> int | None:
    """Parse a valid TCP/UDP port number ``1..65535``."""
    return int(port_s) if port_s and port_s.isascii() and port_s.isdigit() and 1 <= int(port_s) <= 65535 else None


def url_port_str(url: str) -> str | None:
    """Return the validated port string from a URL, or None if absent/invalid."""
    try:
        return None if (port := urlsplit(url).port) is None else str(port)
    except ValueError:
        return None


def resolve_meta_value(val_attr: str | None, res_attr: str | None, arsc: object) -> str | None:
    """Resolve manifest ``meta-data`` distinguishing ``android:value`` from ``android:resource``."""
    is_res = bool(res_attr is not None and (val_attr is None or not val_attr.strip()))
    raw = ((res_attr or "") if is_res else (val_attr or "")).strip()
    if not raw:
        return None
    resolver = getattr(arsc, "resolve_reference", None)
    if raw.startswith("@") or is_res:
        if not callable(resolver):
            return None
        resolved = resolver(raw, allow_bare_decimal_typed=bool(res_attr and not val_attr))
        return resolved.strip() if isinstance(resolved, str) and resolved.strip() else None
    if callable(resolver) and raw.isascii() and raw.isdigit():
        resolved = resolver(raw, allow_bare_decimal_typed=False)
        if isinstance(resolved, str) and resolved.strip():
            return resolved.strip()
    return raw


def turn_pair(text: str, *, prefixed: bool = False) -> tuple[str, str]:
    """Extract a fully literal TURN ``(username, credential)`` pair, rejecting interpolations."""
    fields = {m.group("k").lower(): (m.group("v") or "").strip() for m in ICE_FIELD_RE.finditer(text)}
    uk = ("turn_username", "turnusername") if prefixed else ("username", "turn_username", "turnusername")
    ck = ("turn_credential", "turncredential", "turn_password", "turnpassword")
    if not prefixed:
        ck = ("credential", "password", *ck)
    user = next((fields[k] for k in uk if fields.get(k)), "")
    cred = next((fields[k] for k in ck if fields.get(k)), "")
    return (user, cred) if user and cred and "${" not in user and "${" not in cred else ("", "")

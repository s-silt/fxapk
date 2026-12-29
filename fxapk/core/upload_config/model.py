"""Small, non-secret indicators shared by passive and emulated configuration review."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from fxapk.core.models import endpoint_value_matches_kind

Row = dict[str, Any]
MAX_ROWS = 128
MAX_MEMBER = 32 << 20
MAX_READ = 384 << 20


class Gap(Exception):
    """Only fixed reason codes may cross the worker boundary."""


def unsupported_memory_limit() -> Row:
    return {
        "schema": "upload-config/1",
        "status": "unsupported",
        "targets": [],
        "gaps": ["platform_memory_limit_unavailable"],
        "unique_ips": [],
    }


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tokens(name: str) -> list[str]:
    split = re.sub(r"([A-Z])([A-Z][a-z])", r"\1_\2", name[:512])
    return re.findall(r"[a-z]+", re.sub(r"([a-z])([A-Z])", r"\1_\2", split).lower())


def role(name: str) -> str | None:
    parts = tokens(name)
    words = set(parts)
    # "signUpUrl", "set_up_ip", etc. are not upload verbs. A separate
    # explicit upload verb, e.g. in a nested endpoint, still counts.
    if "up" in words and not any(
        p == "up"
        and (
            i == 0
            or parts[i - 1]
            not in {"sign", "back", "pick", "look", "set", "start", "follow", "top", "pop", "warm"}
        )
        for i, p in enumerate(parts)
    ):
        words.discard("up")
    if not words.intersection(
        {"upload", "upl", "up", "submit", "report", "send", "post", "collect"}
    ):
        return None
    if (
        words.intersection({"mnemonic", "mnemonics", "mnc", "seed", "zjc", "recoveryphrase"})
        or {"recovery", "phrase"} <= words
    ):
        return "mnemonic"
    if "key" in words or words.intersection({"privatekey", "privkey", "prvk", "pk", "pkey"}):
        if words.intersection(
            {
                "api",
                "access",
                "auth",
                "public",
                "token",
                "secret",
                "exchange",
                "certificate",
                "session",
                "client",
                "serverkey",
                "tls",
            }
        ):
            return None
        if "key" in words and not words.intersection({"private", "priv", "wallet", "upl", "up"}):
            return "upload"
        return "private_key"
    return "upload"


def target(value: object, *, allow_literal: bool = False) -> Row | None:
    """Only persist IP/host, scheme, port and a conservative, non-secret route."""
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        return None
    value = value.strip()
    if not value or re.search(r"[\s\\\x00-\x1f\x7f]", value):
        return None
    if allow_literal and "://" not in value and "%" not in value:
        # An IP field without a transport must not acquire a guessed scheme or port.
        try:
            addr = ipaddress.ip_address(value)
            port = None
        except ValueError:
            literal = re.fullmatch(r"(?:\[([a-fA-F0-9:]+)\]|([0-9.]+)):(\d{1,5})", value)
            if not literal or not 1 <= int(literal[3]) <= 65535:
                return None
            try:
                addr = ipaddress.ip_address(literal[1] or literal[2])
            except ValueError:
                return None
            port = int(literal[3])
        return {
            "host": str(addr),
            "ip": str(addr),
            "port": port,
            "explicit_port": port is not None,
            "scheme": None,
            "path": None,
            "url": None,
            "redacted": False,
        }
    try:
        url = urlsplit(value)
        host = url.hostname
        port = url.port
        if not host or url.scheme not in ("http", "https") or port == 0 or url.username is not None:
            return None
        if not host.isascii() or "%" in host:
            return None
        try:
            ip = str(ipaddress.ip_address(host))
        except ValueError:
            ip = None
            if (
                not endpoint_value_matches_kind(host, "domain")
                or "." not in host
                or not re.fullmatch(
                    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[a-zA-Z][a-zA-Z0-9-]{1,62}",
                    host,
                )
            ):
                return None
        display = f"[{host}]" if ":" in host else host
        path = url.path or "/"
        safe = bool(re.fullmatch(r"(?:/[a-zA-Z0-9_.-]{1,20}){0,6}/?", path)) and not re.search(
            r"(?i)/(?:\.{1,2}|auth|secret|token|password|credential|key|[a-f0-9]{12,}|\d{8,})(?:/|$)",
            path,
        )
        route = path if safe else None
        return {
            "host": host,
            "ip": ip,
            "port": port or (443 if url.scheme == "https" else 80),
            "explicit_port": port is not None,
            "scheme": url.scheme,
            "path": route,
            "url": url.scheme + "://" + display + (f":{port}" if port else "") + (route or ""),
            "redacted": bool(url.query or url.fragment or not safe),
        }
    except (ValueError, UnicodeError):
        return None


def add(
    result: Row, value: object, purpose: str, source: str, member: str, digest: str, **extra: Any
) -> None:
    fields = target(value, allow_literal=source == "config")
    if fields is None:
        return
    rec = {
        **fields,
        "role": purpose,
        "source": source,
        "member": member,
        "member_sha256": digest,
        "runtime_observed": False,
        "reachability": "unknown",
        "body_verified": False,
        **extra,
    }
    if len(result["targets"]) >= MAX_ROWS:
        gap(result, "target_limit")
    elif rec not in result["targets"]:
        result["targets"].append(rec)


def gap(result: Row, code: str) -> None:
    if code not in result["gaps"]:
        result["gaps"].append(code)


def projection(review: Row) -> Row:
    """Reduce a saved receipt to vetted IP literals and non-sensitive counts."""
    ips = set()
    targets = review.get("targets")
    trace = review.get("trace")
    events = trace.get("events") if isinstance(trace, dict) else None
    state = review.get("status")
    if isinstance(targets, list):
        for item in targets[:MAX_ROWS]:
            if not isinstance(item, dict):
                continue
            dest = (
                target(item.get("url"))
                if item.get("url")
                else target(item.get("host"), allow_literal=True)
            )
            if dest and dest["ip"] and dest["ip"] == item.get("ip"):
                ips.add(dest["ip"])
    return {
        "status": state if state in ("hit", "partial", "no_match", "failed", "unsupported") else "unknown",
        "candidate_ips": sorted(ips),
        "connect_attempts": len(events) if isinstance(events, list) else None,
        "body_verified": False,
        "reachability": "unknown",
    }

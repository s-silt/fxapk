"""Structured upload destinations in mobile app resources (no network access)."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from typing import Any

from fxapk.core.macho_static import load_plist_safely
from . import resource_scan
from .model import Row, add, gap, role, sha, tokens

_MAX = 512 << 10
_ASSIGN = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_.-]{1,95})\s*[=:]\s*(\S{1,2048})\s*$")
_SECTION = re.compile(r"\[([A-Za-z_][A-Za-z0-9_.-]{0,95})\]")
_NON_DESTINATION = {
    "password",
    "token",
    "secret",
    "auth",
    "credential",
    "credentials",
    "headers",
    "apikey",
    "help",
    "doc",
    "docs",
    "documentation",
    "guide",
    "faq",
    "policy",
    "privacy",
    "terms",
    "example",
    "examples",
    "sample",
    "icon",
    "image",
    "about",
    "manual",
    "session",
}
_ADDRESS = {"ip", "host", "server", "address", "endpoint", "url", "uri", "urls", "endpoints"}


def _purpose(keys: tuple[str, ...]) -> str | None:
    # Do not let a remote ancestor named "upload" turn every nested URL into
    # an endpoint. Retain upload -> payload kind -> address and array forms.
    names = [k for k in keys if k != "[]"]
    if not names or any(set(tokens(k)) & _NON_DESTINATION for k in names):
        return None
    leaf = set(tokens(names[-1]))
    if not role(names[-1]) and not leaf & (
        _ADDRESS
        | {
            "mnemonic",
            "mnemonics",
            "seed",
            "privatekey",
            "privkey",
            "key",
            "mnc",
            "zjc",
            "pk",
        }
    ):
        return None
    kind = role(".".join(names[-3:]))
    if kind == "upload" and len(names) > 2 and not role(".".join(names[-2:])):
        return None
    return kind


def interesting(name: str) -> bool:
    low = name.casefold()
    leaf = low.rsplit("/", 1)[-1]
    return "." not in leaf or leaf.endswith(
        (
            ".plist",
            ".json",
            ".cfg",
            ".conf",
            ".properties",
            ".ini",
            ".txt",
            ".config",
            ".env",
            ".dat",
            ".xml",
        )
    )


def _assignments(value: bytes, kind: str) -> tuple[Any, str] | None:
    """Read simple properties or named INI sections without interpolation."""
    if b"\0" in value or len(value) > 131072:
        return None
    pairs: dict[str, Any] = {}
    current = pairs
    sectioned = False
    found = False
    for line in value.decode("utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if re.match(r"^https?://", line, re.I):
            # Two standalone reference URLs do not define duplicate "https" keys.
            continue
        if line.startswith("["):
            section = _SECTION.fullmatch(line)
            if section is None or section[1] in pairs:
                raise ValueError()
            sectioned = True
            current = {}
            pairs[section[1]] = current
            continue
        if m := _ASSIGN.fullmatch(line):
            if m[1] in current:
                raise ValueError()
            current[m[1]] = m[2].strip("\"'")
            found = True
    return (pairs, kind + ("ini" if sectioned else "properties")) if found else None


def _decode(raw: bytes, name: str = "", receipt: Row | None = None) -> tuple[Any, str] | None:
    value = raw if raw.startswith(b"bplist") else raw.strip()
    kind = ""
    if 24 <= len(value) <= _MAX and re.fullmatch(rb"[A-Fa-f0-9]+", value) and len(value) % 2 == 0:
        value = bytes.fromhex(value.decode())
        kind = "hex/"
    elif 24 <= len(value) <= _MAX and re.fullmatch(rb"[A-Za-z0-9+/]+=*", value):
        try:
            value = base64.b64decode(value, validate=True)
            kind = "base64/"
        except binascii.Error:
            return None
    # Respect explicit structural magic even when a resource was renamed.
    first = value.removeprefix(b"\xef\xbb\xbf").lstrip()
    is_java = name.lower().endswith(".properties") or (
        not name and b"=" in value and re.search(rb"\\\r?\n", value) is not None
    )
    if is_java and not first.startswith((b"{", b"[", b"<", b"bplist")):
        if b"\0" in value:
            raise ValueError()
        fields, joins = resource_scan.properties(value if kind else raw)
        if receipt is not None:
            resource_scan.text_receipt(receipt, name, raw, "java_properties", len(fields), joins)
        return fields, kind + "properties"
    # Don't parse arbitrary dictionaries, localisation tables or word lists as configs.
    if not re.search(rb"(?i)upl(?:oad)?|submit|send|post|report|collect|https?:|_up\b|up_", value):
        return None
    if value.startswith((b"bplist", b"<plist")) or (
        value.startswith(b"<?xml") and b"<plist" in value[:4096]
    ):
        obj, reason = load_plist_safely(value, max_bytes=_MAX)
        if reason:
            raise ValueError()
        return obj, kind + "plist"
    if value.startswith((b"<?xml", b"<resources", b"<map")):
        # A small, strict subset of plain Android resource/preferences XML.
        # No DTD, entity definitions, external references or binary XML.
        import xml.etree.ElementTree as ET

        if b"<!" in value or b"\0" in value:
            return None
        try:
            root = ET.fromstring(value.decode("utf-8-sig"))
        except ET.ParseError as exc:
            raise ValueError() from exc
        if root.tag not in ("map", "resources"):
            return None
        pairs = {}
        for child in root:
            field_name = child.get("name")
            if child.tag != "string" or not field_name or len(child) or not child.text:
                continue
            if field_name in pairs:
                raise ValueError()
            pairs[field_name] = child.text.strip()
        return pairs, kind + "xml"
    if first.startswith(b"[") and re.match(
        rb"\[[A-Za-z_][A-Za-z0-9_.-]{0,95}\][ \t]*[\r\n]", first
    ):
        return _assignments(value, kind)
    if first.startswith((b"{", b"[")):

        def unique(pairs):
            out = {}
            for k, v in pairs:
                if k in out:
                    raise ValueError()
                out[k] = v
            return out

        return json.loads(value, object_pairs_hook=unique), kind + "json"
    decoded = _assignments(value, kind)
    if (
        decoded is None
        and receipt is not None
        and b"\0" not in value
        and re.search(rb"(?im)^[ \t]*https?://", value)
    ):
        resource_scan.text_receipt(receipt, name, raw, "reference_text", 0)
    return decoded


def inspect(result: Row, name: str, raw: bytes) -> None:
    if not 1 <= len(raw) <= _MAX:
        return
    try:
        decoded = _decode(raw, name, result)
    except (ValueError, RecursionError, UnicodeError):
        gap(result, "config_parse_incomplete")
        return
    if not decoded:
        return
    obj, fmt = decoded
    todo: list[tuple[Any, tuple[str, ...], dict | None]] = [(obj, (), None)]
    count = 0
    digest = sha(raw)
    while todo:
        node, keys, parent = todo.pop()
        count += 1
        if count > 65536 or len(todo) > 65536:
            gap(result, "config_item_limit")
            return
        if len(keys) > 16:
            gap(result, "config_depth_limit")
            continue
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and len(k) <= 128:
                    todo.append((v, keys + (k,), node))
        elif isinstance(node, list):
            todo.extend((child, keys + ("[]",), None) for child in node)
        elif isinstance(node, str):
            if len(node) > 2048 or (kind := _purpose(keys)) is None:
                continue
            field = next(k for k in reversed(keys) if k != "[]")
            # Never borrow a port or scheme from a different object.
            value = node
            if "://" not in node:
                if not isinstance(parent, dict) or not set(tokens(field)) & _ADDRESS:
                    continue
                scheme = parent.get("scheme", parent.get("protocol"))
                port = parent.get("port")
                if port is not None and not re.fullmatch(r"[0-9]{1,5}", str(port)):
                    continue
                if scheme is None:
                    if port is not None:
                        node = (f"[{node}]" if ":" in node else node) + f":{port}"
                    add(result, node, kind, "config", name, digest, format=fmt, field_index=count)
                    continue
                if scheme not in ("http", "https"):
                    continue
                if ":" in node:
                    try:
                        node = "[" + str(ipaddress.IPv6Address(node)) + "]"
                    except ValueError:
                        gap(result, "invalid_config_host")
                        continue
                if any(x in node for x in "/?#@"):
                    continue
                path = parent.get("path", "/")
                if not isinstance(path, str) or not path.startswith("/"):
                    continue
                value = scheme + "://" + node + (f":{port}" if port is not None else "") + path
            add(result, value, kind, "config", name, digest, format=fmt, field_index=count)

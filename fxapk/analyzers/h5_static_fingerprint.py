"""Passive fingerprints for one local, caller-identified H5 asset; never execute it.

Markers describe declared UI/build structures, not an app's identity, behavior,
payment provider, ownership, or maliciousness. No source text or URLs are returned.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Literal


@dataclass(frozen=True)
class H5Fingerprint:
    marker: Literal["unknown", "payment_form_fields", "webpack_source_map"] = "unknown"
    gap: Literal["", "budget", "unsupported", "malformed"] = ""


_MAX_BYTES = 32_768
_VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())
_INERT = frozenset("script style template noscript textarea iframe title xmp noembed noframes".split())


class _Gap(ValueError):
    pass


class _Budget(ValueError):
    pass


class _FormScanner(HTMLParser):
    """Conservative balanced-tag subset. No browser-style error recovery."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.stack: list[str] = []
        self.fields: set[str] = set()
        self.found = False
        self.count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.count += 1
        if self.count > 512 or len(self.stack) >= 48 or len(attrs) > 64:
            raise _Budget
        data = dict(attrs)
        if len(attrs) != len(data) or tag in {"svg", "math", "plaintext", "select", "option", "optgroup"}:
            raise _Gap
        if not _INERT.intersection(self.stack):
            if tag == "form":
                if "form" in self.stack:
                    raise _Gap
                self.fields.clear()
            elif tag == "input" and "form" in self.stack and "form" not in data:
                if (data.get("type") or "text").lower() in {"text", "tel", "number"}:
                    field = (data.get("autocomplete") or "").strip().lower()
                    if field in {"cc-number", "cc-exp"}:
                        self.fields.add(field)
        if tag not in _VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in _VOID:
            raise _Gap
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if not self.stack or self.stack.pop() != tag:
            raise _Gap
        if tag == "form" and not _INERT.intersection(self.stack):
            self.found |= self.fields == {"cc-number", "cc-exp"}
            self.fields.clear()

    def handle_decl(self, decl: str) -> None:
        if decl.lower() != "doctype html":
            raise _Gap

    def unknown_decl(self, data: str) -> None:
        raise _Gap

    def handle_pi(self, data: str) -> None:
        raise _Gap


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise _Gap
    return obj


def _reject_constant(_token: str) -> None:
    raise _Gap


def fingerprint_h5_asset(payload: bytes, *, kind: Literal["html", "source_map"]) -> H5Fingerprint:
    """Check same-asset structural evidence; ambiguous/oversized input gives no marker."""
    if len(payload) > _MAX_BYTES:
        return H5Fingerprint(gap="budget")
    try:
        source = payload.decode("utf-8-sig")
        if "\x00" in source:
            raise _Gap
        if kind == "html":
            scanner = _FormScanner()
            scanner.feed(source)
            if scanner.rawdata:
                raise _Gap
            scanner.close()
            if scanner.stack:
                raise _Gap
            if scanner.found:
                return H5Fingerprint("payment_form_fields")
        elif kind == "source_map":
            doc = json.loads(source, object_pairs_hook=_unique, parse_constant=_reject_constant)
            if not isinstance(doc, dict) or type(doc.get("version")) is not int:
                raise _Gap
            paths = doc.get("sources")
            if doc["version"] != 3 or not isinstance(paths, list):
                return H5Fingerprint(gap="unsupported")
            if len(paths) > 256:
                raise _Budget
            if not all(isinstance(p, str) for p in paths):
                raise _Gap
            names = doc.get("names")
            if not isinstance(doc.get("mappings"), str) or not isinstance(names, list):
                raise _Gap
            if not all(isinstance(name, str) for name in names):
                raise _Gap
            if any(p.startswith("webpack://") and p[10:].strip("/") for p in paths):
                return H5Fingerprint("webpack_source_map")
        else:
            return H5Fingerprint(gap="unsupported")
    except _Budget:
        return H5Fingerprint(gap="budget")
    except (ValueError, RecursionError, AssertionError):
        return H5Fingerprint(gap="malformed")
    return H5Fingerprint()
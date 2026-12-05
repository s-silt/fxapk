"""Rank offline, hash-bound infrastructure leads from two independent stages."""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

FEATURES = ("bucket_namespace", "gateway_endpoint", "corroborating_records")
WEB_KINDS = ("download_bucket", "gateway_response")
APP_KINDS = ("static_update", "decoded_config")
HEX = re.compile(r"[0-9a-f]{64}")
LIMIT = 256

def _pairs(items):
    result = {}
    for key, value in items:
        key = unicodedata.normalize("NFC", key)
        if key in result:
            raise ValueError("duplicate canonical key")
        result[key] = value
    return result


def _normal(value):
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if type(value) is int and -(2**63) <= value < 2**63:
        return value
    if isinstance(value, list):
        return [_normal(item) for item in value]
    if isinstance(value, dict):
        return _pairs((key, _normal(item)) for key, item in value.items())
    raise ValueError("unexpected policy value")


def canonical(value):
    return json.dumps(_normal(value), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def seal(policy):
    body = dict(policy)
    body.pop("sha256", None)
    return {**body, "sha256": hashlib.sha256(canonical(body)).hexdigest()}


def _read(path):
    with Path(path).open("rb") as reader:
        raw = reader.read(65537)
    if len(raw) > 65536:
        raise ValueError("policy too large")
    policy = _normal(json.loads(raw, object_pairs_hook=_pairs))
    if not isinstance(policy, dict) or policy.get("sha256") != seal(policy)["sha256"]:
        raise ValueError("policy digest mismatch")
    return policy


@dataclass(frozen=True)
class Observation:
    kind: str
    url: str
    evidence_sha256: str
    source_archive_sha256: str
    pointer: str
    complete: bool
    bound: bool
    scope: str


def _excluded_host(url):
    try:
        if isinstance(url, str) and len(url) <= 8192:
            host = urlsplit(url).hostname
            return host.rstrip(".").encode("idna").decode("ascii").lower() if host else None
    except (ValueError, UnicodeError):
        return None
    return None


def _address(url, allow_query=False):
    if not isinstance(url, str) or len(url) > 8192 or any(ord(c) <= 32 for c in url):
        return None
    try:
        loc = urlsplit(unicodedata.normalize("NFC", url))
        if loc.scheme not in ("https", "http") or not loc.hostname or loc.username is not None:
            return None
        if (loc.query or loc.fragment) and not allow_query:
            return None
        host = loc.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        port = loc.port if loc.port is not None else (443 if loc.scheme == "https" else 80)
        path = loc.path
        if (not re.fullmatch(r"[a-z0-9.-]+", host) or not path.startswith("/")
                or "\\" in path or "//" in path or "%" in path
                or any(item in (".", "..") for item in path.split("/"))):
            return None
        return (loc.scheme, host, port, path)
    except (ValueError, UnicodeError):
        return None


def _path_digest(archive, value):
    return hashlib.sha256((archive + "\0" + value).encode("utf-8")).hexdigest()


def eligible(same_host, same_port, same_resource, verified, independent, typed, *,
             conjunction=all):
    return conjunction((same_host, same_port, same_resource, verified, independent, typed))


def scope_gate(complete, bound, dedicated, clear_host, conjunction=all):
    return conjunction((complete, bound, dedicated, clear_host))


def _valid(row, archive, clear_host):
    return (scope_gate(row.complete is True, row.bound is True, row.scope == "dedicated", clear_host)
            and bool(HEX.fullmatch(row.evidence_sha256)) and row.source_archive_sha256 == archive
            and isinstance(row.pointer, str) and 0 < len(row.pointer) <= 512)


class HandoffCorrelator:
    def __init__(self, path):
        p = _read(path)
        if (set(p) != {"schema", "features", "weights", "scale", "sha256"}
                or p["schema"] != "fxapk.handoff-correlator.v1" or p["features"] != list(FEATURES)
                or p["scale"] != 64 or not isinstance(p["weights"], list)
                or len(p["weights"]) != len(FEATURES)
                or any(type(x) is not int or not 0 <= x <= 2**32 for x in p["weights"])):
            raise ValueError("invalid correlation policy")
        self.weights = tuple(p["weights"])

    def correlate(self, web_rows, app_rows, archive_digest):
        if not isinstance(archive_digest, str) or not HEX.fullmatch(archive_digest):
            raise ValueError("invalid archive digest")
        if len(web_rows) > LIMIT or len(app_rows) > LIMIT:
            raise ValueError("evidence row budget exceeded")
        blocked = set()
        for row in (*web_rows, *app_rows):
            host = _excluded_host(row.url)
            if host and (row.kind in ("shortener", "redirect", "public_distribution", "inherited")
                         or row.scope in ("shared", "inherited")):
                blocked.add(host)
        indexed = {}
        for row in app_rows:
            addr = _address(row.url, allow_query=row.kind == "static_update")
            if row.kind in APP_KINDS and addr and _valid(row, archive_digest, addr[1] not in blocked):
                indexed.setdefault(addr[:3], []).append((row, addr[3]))
        results = {}
        for page in web_rows:
            addr = _address(page.url, allow_query=page.kind == "download_bucket")
            if page.kind not in WEB_KINDS or not addr or not _valid(page, archive_digest, addr[1] not in blocked):
                continue
            for app, app_path in indexed.get(addr[:3], ()):
                bucket = (page.kind, app.kind) == ("download_bucket", "static_update")
                gateway = (page.kind, app.kind) == ("gateway_response", "decoded_config")
                # A path-style bucket requires the same explicit namespace. The caller
                # classifies upstream scope separately from exact path comparison.
                prefix = addr[3].split("/", 2)
                same = (len(prefix) == 3 and bool(prefix[1]) and bool(prefix[2])
                        and app_path.startswith("/" + prefix[1] + "/") and bool(app_path.split("/", 2)[-1])
                        if bucket else addr[3] == app_path and addr[3] != "/")
                flags = (True, True, same, True, page.evidence_sha256 != app.evidence_sha256,
                         bucket or gateway)
                if eligible(*flags):
                    kind = "bucket_namespace" if bucket else "gateway_endpoint"
                    key = (kind, addr[:3], prefix[1] if bucket else app_path,
                           page.evidence_sha256, page.pointer, app.evidence_sha256, app.pointer)
                    results[key] = {
                        "kind": kind, "scheme": addr[0], "host": addr[1], "port": addr[2],
                        "resource_sha256": _path_digest(archive_digest, prefix[1] if bucket else app_path),
                        "score": sum(w * v for w, v in zip(self.weights, (int(bucket), int(gateway), 2 + int(gateway)), strict=True)),
                        "evidence": [page.evidence_sha256, app.evidence_sha256],
                        "location_sha256": [_path_digest(archive_digest, row.pointer) for row in (page, app)],
                        "disposition": "infrastructure_lead", "web_source": "saved_web_capture",
                        "app_source": app.kind,
                    }
        return sorted(results.values(), key=lambda r: (-r["score"], r["kind"], r["host"], r["location_sha256"]))

"""Projected, allowlist-only corpus_match view over manifest entries.

Only typed, non-secret metadata crosses the boundary: canonical sample identity
hashes, canonical Android package identifiers, validated semantic verdicts,
passive JA4 cross-case overlap receipts, and bounded case counts. Never raw
paths, never config/secret values, never raw tool errors, never unvalidated
freeform version strings, and never raw private case labels.
"""

from __future__ import annotations

import re
from typing import Mapping
from fxapk.core.case_identity import normalize_case_id

MAX_MATCHES = 32
MAX_QUERY_LEN = 256
MAX_ENTRIES_SCANNED = 100_000
MAX_CASE_IDS_SCANNED = 4_096
MAX_PASSIVE_JA4_PER_ENTRY = 16

_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_PACKAGE_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", re.ASCII)
_JA4_RE = re.compile(r"[tq](?:1[0-3]|s3|00)[di][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}", re.ASCII)

_ALLOWED_EVIDENCE_SURFACES = frozenset({"static", "unpacked"})
_ALLOWED_RELATION_STATUSES = frozenset({"qualified_candidates", "unknown"})
_ALLOWED_REPACK_VERDICTS = frozenset({"self_built", "repack_suspected", "unknown"})

RECORD_ACTIVE = "active"
RECORD_QUARANTINED = "quarantined"


def _is_quarantined(entry: Mapping[str, object]) -> bool:
    return entry.get("record_state", RECORD_ACTIVE) == RECORD_QUARANTINED


def _is_active(entry: Mapping[str, object]) -> bool:
    return entry.get("record_state", RECORD_ACTIVE) == RECORD_ACTIVE


def _canonical_sha256(value: object) -> str | None:
    if isinstance(value, str) and _SHA256_RE.fullmatch(value):
        return value
    return None


def _canonical_package_name(value: object) -> str | None:
    if isinstance(value, str) and len(value) <= MAX_QUERY_LEN and _PACKAGE_NAME_RE.fullmatch(value):
        return value
    return None


def _canonical_ja4(value: object) -> str | None:
    if isinstance(value, str) and _JA4_RE.fullmatch(value):
        return value
    return None


def _valid_case_id(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        normalized = normalize_case_id(value)
    except ValueError:
        return None
    if "/" in normalized or "\\" in normalized or normalized in {".", ".."}:
        return None
    if len(normalized) >= 2 and normalized[0].isascii() and normalized[0].isalpha() and normalized[1] == ":":
        return None
    return normalized


def _case_count_info(entry: Mapping[str, object]) -> tuple[int, bool]:
    case_ids = entry.get("case_ids")
    if isinstance(case_ids, list):
        cleaned: set[str] = set()
        # A bounded prefix yields a lower bound, never an exact total.
        exact = len(case_ids) <= MAX_CASE_IDS_SCANNED
        for raw in case_ids[:MAX_CASE_IDS_SCANNED]:
            c = _valid_case_id(raw)
            if c is not None:
                cleaned.add(c)
            else:
                exact = False
        return len(cleaned), exact
    raw_legacy = entry.get("case_id")
    if raw_legacy is None:
        return 0, True
    legacy = _valid_case_id(raw_legacy)
    if legacy is not None:
        return 1, True
    return 0, False


def project_entry(entry: Mapping[str, object]) -> dict:
    """Project one manifest row onto the strictly validated public shape."""
    out: dict[str, object] = {}
    if entry.get("sample_sha256_synthetic") is not True:
        sha = _canonical_sha256(entry.get("sample_sha256"))
        if sha is not None:
            out["sample_sha256"] = sha
    pkg = _canonical_package_name(entry.get("package_name"))
    if pkg is not None:
        out["package_name"] = pkg
    surface = entry.get("evidence_surface")
    if isinstance(surface, str) and surface in _ALLOWED_EVIDENCE_SURFACES:
        out["evidence_surface"] = surface
    rel_status = entry.get("relation_status")
    if isinstance(rel_status, str) and rel_status in _ALLOWED_RELATION_STATUSES:
        out["relation_status"] = rel_status
    verdict = entry.get("repack_identity_verdict")
    if not (isinstance(verdict, str) and verdict in _ALLOWED_REPACK_VERDICTS):
        verdict = entry.get("repack_verdict")
    if isinstance(verdict, str) and verdict in _ALLOWED_REPACK_VERDICTS:
        out["repack_verdict"] = verdict
    case_count, case_count_exact = _case_count_info(entry)
    out["case_count"] = case_count
    out["case_count_exact"] = case_count_exact
    fps = entry.get("passive_ja4")
    if isinstance(fps, list) and len(fps) <= MAX_PASSIVE_JA4_PER_ENTRY:
        valid = sorted({f for f in fps if _canonical_ja4(f) is not None})
        if valid:
            out["passive_ja4"] = valid
    return out


def corpus_match(
    entries: list[dict],
    *,
    sample_sha256: object = None,
    package_name: object = None,
    passive_ja4: object = None,
) -> dict:
    """Match manifest rows by exact typed identity fields; bounded in and out.

    All filters are optional but at least one must be present and well-formed;
    empty or invalid filters fail closed with a structured reason string, never
    a raw exception or echo of the offending input.
    """
    sha: str | None = None
    if sample_sha256 is not None:
        sha = _canonical_sha256(sample_sha256)
        if sha is None:
            return {
                "status": "invalid_query",
                "reason": "invalid sample_sha256",
                "matches": [],
            }

    pkg: str | None = None
    if package_name is not None:
        pkg = _canonical_package_name(package_name)
        if pkg is None:
            return {
                "status": "invalid_query",
                "reason": "invalid package_name",
                "matches": [],
            }

    fp: str | None = None
    if passive_ja4 is not None:
        fp = _canonical_ja4(passive_ja4)
        if fp is None:
            return {
                "status": "invalid_query",
                "reason": "invalid passive_ja4",
                "matches": [],
            }

    if sha is None and pkg is None and fp is None:
        return {
            "status": "invalid_query",
            "reason": "at least one filter required",
            "matches": [],
        }

    matches: list[dict] = []
    truncated = len(entries) > MAX_ENTRIES_SCANNED
    scanned = 0
    for entry in entries[:MAX_ENTRIES_SCANNED]:
        scanned += 1
        if not isinstance(entry, dict) or not _is_active(entry):
            continue
        if sha is not None:
            if entry.get("sample_sha256_synthetic") is True or entry.get("sample_sha256") != sha:
                continue
        if pkg is not None and entry.get("package_name") != pkg:
            continue
        if fp is not None:
            fps = entry.get("passive_ja4")
            if not isinstance(fps, list) or len(fps) > MAX_PASSIVE_JA4_PER_ENTRY or fp not in fps:
                continue
        if len(matches) >= MAX_MATCHES:
            truncated = True
            break
        matches.append(project_entry(entry))
    return {
        "status": "ok",
        "match_count": len(matches),
        "truncated": truncated,
        "entries_scanned": scanned,
        "matches": matches,
    }

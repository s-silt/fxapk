"""Bounded, read-only projected views over digest-verified archived reports.

Three pure query helpers over the local corpus:
- ``evidence_slice``: typed allowlisted metadata for a 16-hex ``evidence_id``.
- ``blocked_claims``: known claim/source visibility codes from ``meta.visibility``.
- ``five_layer_attribution``: known closure layer statuses and fixed provider
  request guidance from ``meta.closure.targets``.

All report selection uses exact canonical ``sample_sha256`` (and optional exact
``report_bytes_sha256``), validates manifest+catalog revision across the read,
and never returns raw paths, snippets, locations, provenance, URLs, IPs, keys,
or raw exception text.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from fxapk.core.closure.layers import (
    CLOSURE_COMPLETE,
    CLOSURE_FAILED,
    CLOSURE_PARTIAL,
    LAYER_NAMES,
)
from fxapk.core.models import EvidenceScope
from fxapk.core.provider_review import ROLES as PROVIDER_ROLES
from fxapk.core.visibility import (
    PERSISTED_VISIBILITY_INVALID_NOTE,
    VIS_UNKNOWN,
    _CLAIM_REQUIREMENTS,
    normalize_saved_visibility_level,
    persisted_visibility_containers_valid,
    project_saved_java_visibility,
)
from fxapk_mcp.corpus_io import (
    CorpusReadError,
    read_manifest_entries_with_snapshot,
    verified_report_bytes,
)

MAX_ENTRIES_SCANNED = 100_000
MAX_PARENTS_PER_COLLECTION = 50_000
MAX_EVIDENCE_PER_PARENT = 1_000
MAX_EVIDENCE_MATCHES = 32
MAX_CLOSURE_TARGETS = 32
MAX_PER_IP_PROVIDER_ENTRIES = 32

_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_EVIDENCE_ID_RE = re.compile(r"[0-9a-f]{16}", re.ASCII)

_EVIDENCE_COLLECTIONS = ("leads", "endpoints", "findings")
_EVIDENCE_BUCKETS = ("source_refs", "evidences")

_ALLOWED_EVIDENCE_SOURCES = frozenset(
    {
        "cert",
        "derived-native",
        "dex",
        "external-web-observation",
        "jadx",
        "js",
        "manifest",
        "native",
        "resource",
        "runtime",
        "runtime-decrypted",
        "runtime-derived",
        "runtime-modified",
        "runtime-pcap",
        "runtime-probe",
        "runtime-tls-decrypted",
        "runtime-tshark",
        "static-dex-xref",
    }
)
_ALLOWED_EVIDENCE_SCOPES = frozenset(scope.value for scope in EvidenceScope)
_ALLOWED_STRUCTURE_STATUSES = frozenset(
    {"parsed", "verified", "invalid", "malformed", "failed", "unsupported", "name-only", "unknown"}
)
_ALLOWED_REFERENCE_STATUSES = frozenset(
    {
        "referenced",
        "resolved",
        "name-only",
        "name_only",
        "comment-only",
        "comment_only",
        "unreferenced",
        "unknown",
    }
)
_ALLOWED_REACHABILITY = frozenset({"reachable", "unreachable", "non-executable", "unknown"})

_KNOWN_CLAIM_CODES = frozenset(_CLAIM_REQUIREMENTS.keys())
_KNOWN_SOURCES = tuple(sorted({src for needs in _CLAIM_REQUIREMENTS.values() for src in needs}))
_KNOWN_SOURCE_CODES = frozenset(_KNOWN_SOURCES)

_ALLOWED_CLOSURE_STATUSES = frozenset({CLOSURE_COMPLETE, CLOSURE_PARTIAL, CLOSURE_FAILED})
_ALLOWED_TARGET_KINDS = frozenset({"url", "domain", "ip"})
_ALLOWED_ORIGIN_STATUSES = frozenset({CLOSURE_COMPLETE, "missing", "not_applicable"})
_ALLOWED_GAP_CODES = frozenset((*LAYER_NAMES, "origin", "resolved_ip_limit"))
_ALLOWED_RELATIONSHIP_STATUSES = frozenset({"supported_by_layer_evidence", "candidate", "unknown"})

_KNOWN_PROVIDER_ROLES = frozenset(PROVIDER_ROLES)
_REQUIRED_IDENTIFIERS = (
    "IP/domain",
    "port/protocol",
    "event time window with timezone",
    "App-to-endpoint evidence",
)
_EDGE_EVIDENCE_CHECKLIST = (
    "customer identity",
    "domain and account binding",
    "payment records",
    "control-plane login logs",
    "origin configuration",
    "access and origin logs",
)
_HOSTING_EVIDENCE_CHECKLIST = (
    "tenant identity",
    "instance binding",
    "payment records",
    "control-plane login logs",
    "access and origin logs",
)
_PROVIDER_REQUEST_PROFILES: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    "edge_delivery": (
        "edge_provider",
        _EDGE_EVIDENCE_CHECKLIST,
        _REQUIRED_IDENTIFIERS,
    ),
    "hosting_or_network_provider": (
        "hosting_provider",
        _HOSTING_EVIDENCE_CHECKLIST,
        _REQUIRED_IDENTIFIERS,
    ),
    "unresolved": ("unknown", (), ()),
}


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"invalid JSON constant: {token}")


def _canonical_sha256(value: object) -> str | None:
    if isinstance(value, str) and _SHA256_RE.fullmatch(value):
        return value
    return None


def _canonical_evidence_id(value: object) -> str | None:
    if isinstance(value, str) and _EVIDENCE_ID_RE.fullmatch(value):
        return value
    return None


def _load_selected_report(
    root: Path,
    *,
    sample_sha256: object,
    report_bytes_sha256: object = None,
) -> tuple[dict[str, Any] | None, str | None, str | None, dict[str, Any] | None]:
    """Select one active report by exact canonical digest(s) and load verified JSON."""
    sha = _canonical_sha256(sample_sha256)
    if sha is None:
        return None, None, None, {"status": "invalid_query", "reason": "invalid sample_sha256"}

    report_digest: str | None = None
    if report_bytes_sha256 is not None:
        report_digest = _canonical_sha256(report_bytes_sha256)
        if report_digest is None:
            return (
                None,
                None,
                None,
                {"status": "invalid_query", "reason": "invalid report_bytes_sha256"},
            )

    try:
        entries, snap = read_manifest_entries_with_snapshot(root)
    except CorpusReadError:
        return None, None, None, {"status": "unavailable", "reason": "corpus read failed"}

    matched: list[dict[str, Any]] = []
    for entry in entries[:MAX_ENTRIES_SCANNED]:
        if not isinstance(entry, dict):
            continue
        if entry.get("record_state", "active") != "active":
            continue
        if entry.get("sample_sha256_synthetic") is True or entry.get("sample_sha256") != sha:
            continue
        if report_digest is not None and entry.get("report_bytes_sha256") != report_digest:
            continue
        matched.append(entry)

    if not matched:
        return None, None, None, {"status": "not_found", "reason": "no matching active report"}
    if len(matched) > 1:
        return (
            None,
            None,
            None,
            {
                "status": "ambiguous",
                "reason": "multiple active reports match selection",
                "match_count": len(matched),
            },
        )

    selected_row = matched[0]
    selected_digest = _canonical_sha256(selected_row.get("report_bytes_sha256"))
    if selected_digest is None:
        return None, None, None, {"status": "unavailable", "reason": "report read failed"}

    try:
        raw = verified_report_bytes(root, selected_row, _snapshot=snap)
    except CorpusReadError:
        return None, None, None, {"status": "unavailable", "reason": "report read failed"}

    try:
        payload = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return None, None, None, {"status": "unavailable", "reason": "malformed report"}

    if not isinstance(payload, dict):
        return None, None, None, {"status": "unavailable", "reason": "malformed report"}

    meta = payload.get("meta")
    report_sha = _canonical_sha256(meta.get("sample_sha256")) if isinstance(meta, Mapping) else None
    if report_sha != sha:
        return None, None, None, {"status": "unavailable", "reason": "report identity mismatch"}

    return payload, sha, selected_digest, None


def _allow(value: object, allowed: frozenset[str], default: str = "unknown") -> str:
    return value if isinstance(value, str) and value in allowed else default


def _project_evidence_item(collection: str, item: Mapping[str, Any]) -> dict[str, Any]:
    raw_scope = item.get("scope")
    if raw_scope is None:
        scope = EvidenceScope.LEGACY_UNSPECIFIED.value
    else:
        scope = _allow(raw_scope, _ALLOWED_EVIDENCE_SCOPES)
    return {
        "collection": collection,
        "source": _allow(item.get("source"), _ALLOWED_EVIDENCE_SOURCES),
        "evidence_scope": scope,
        "status": {
            "structure_status": _allow(item.get("structure_status"), _ALLOWED_STRUCTURE_STATUSES),
            "reference_status": _allow(item.get("reference_status"), _ALLOWED_REFERENCE_STATUSES),
            "reachability": _allow(item.get("reachability"), _ALLOWED_REACHABILITY),
        },
    }


def project_evidence_slice(report: Mapping[str, Any], *, evidence_id: object) -> dict[str, Any]:
    """Pure projection of typed evidence metadata matching a 16-hex ``evidence_id``."""
    eid = _canonical_evidence_id(evidence_id)
    if eid is None:
        return {"status": "invalid_query", "reason": "invalid evidence_id"}

    matches: list[dict[str, Any]] = []
    total_matches = 0
    truncated = False
    scan_truncated = False

    for collection in _EVIDENCE_COLLECTIONS:
        parents = report.get(collection)
        if not isinstance(parents, list):
            continue
        if len(parents) > MAX_PARENTS_PER_COLLECTION:
            scan_truncated = True
        for parent in parents[:MAX_PARENTS_PER_COLLECTION]:
            if not isinstance(parent, Mapping):
                continue
            for bucket_name in _EVIDENCE_BUCKETS:
                bucket = parent.get(bucket_name)
                if not isinstance(bucket, list):
                    continue
                if len(bucket) > MAX_EVIDENCE_PER_PARENT:
                    scan_truncated = True
                for item in bucket[:MAX_EVIDENCE_PER_PARENT]:
                    if not isinstance(item, Mapping):
                        continue
                    if item.get("evidence_id") != eid:
                        continue
                    total_matches += 1
                    if len(matches) < MAX_EVIDENCE_MATCHES:
                        matches.append(_project_evidence_item(collection, item))
                    else:
                        truncated = True

    truncated = truncated or scan_truncated

    if total_matches == 0:
        if truncated:
            return {
                "status": "partial",
                "reason": "evidence scan truncated before match found",
                "evidence_id": eid,
                "match_count": 0,
                "multiple_matches": False,
                "truncated": True,
                "matches": [],
            }
        return {
            "status": "not_found",
            "reason": "evidence_id not found",
            "evidence_id": eid,
            "match_count": 0,
            "multiple_matches": False,
            "truncated": False,
            "matches": [],
        }

    return {
        "status": "partial" if truncated else "ok",
        "evidence_id": eid,
        "match_count": total_matches,
        "multiple_matches": total_matches > 1,
        "truncated": truncated,
        "matches": matches,
    }


def evidence_slice(
    root: Path,
    *,
    sample_sha256: object,
    evidence_id: object,
    report_bytes_sha256: object = None,
) -> dict[str, Any]:
    """Return bounded, typed evidence metadata for ``evidence_id`` in one active report."""
    if _canonical_evidence_id(evidence_id) is None:
        return {"status": "invalid_query", "reason": "invalid evidence_id"}

    report, sha, digest, err = _load_selected_report(
        root,
        sample_sha256=sample_sha256,
        report_bytes_sha256=report_bytes_sha256,
    )
    if err is not None:
        return err
    assert report is not None and sha is not None and digest is not None

    out = project_evidence_slice(report, evidence_id=evidence_id)
    out["sample_sha256"] = sha
    out["report_bytes_sha256"] = digest
    return out


def project_blocked_claims(report: Mapping[str, Any]) -> dict[str, Any]:
    """Pure projection of known claim/source visibility codes from ``meta.visibility``."""
    meta = report.get("meta")
    if not isinstance(meta, Mapping):
        return {"status": "unavailable", "reason": "visibility metadata missing"}
    if meta.get("visibility") is None:
        return {"status": "unavailable", "reason": "visibility metadata missing"}

    visibility = project_saved_java_visibility(meta if isinstance(meta, dict) else dict(meta))
    if not isinstance(visibility, dict) or not persisted_visibility_containers_valid(visibility):
        return {"status": "unavailable", "reason": PERSISTED_VISIBILITY_INVALID_NOTE}

    raw_sources = visibility.get("sources")
    raw_blocked = visibility.get("blocked_claims", [])
    if not isinstance(raw_sources, Mapping) or not isinstance(raw_blocked, list):
        return {"status": "unavailable", "reason": "visibility metadata incomplete"}

    sources: dict[str, str] = {}
    present_known_sources = 0
    invalid_level = False
    for src in _KNOWN_SOURCES:
        if src not in raw_sources:
            sources[src] = VIS_UNKNOWN
            continue
        present_known_sources += 1
        info = raw_sources[src]
        if isinstance(info, Mapping):
            level, invalid = normalize_saved_visibility_level(info.get("visibility"))
        elif isinstance(info, str):
            level, invalid = normalize_saved_visibility_level(info)
        else:
            level, invalid = VIS_UNKNOWN, True
        sources[src] = level
        invalid_level |= invalid

    if present_known_sources == 0:
        return {"status": "unavailable", "reason": "visibility metadata incomplete"}

    blocked = sorted({c for c in raw_blocked if isinstance(c, str) and c in _KNOWN_CLAIM_CODES})
    blocked_set = set(blocked)

    claims: dict[str, dict[str, Any]] = {}
    raw_claims = visibility.get("claims")
    if isinstance(raw_claims, Mapping):
        for claim in sorted(_KNOWN_CLAIM_CODES):
            entry = raw_claims.get(claim)
            if not isinstance(entry, Mapping):
                continue
            raw_missing = entry.get("missing_sources")
            raw_unassessed = entry.get("unassessed_sources")
            missing = (
                sorted({s for s in raw_missing if isinstance(s, str) and s in _KNOWN_SOURCE_CODES})
                if isinstance(raw_missing, list)
                else []
            )
            unassessed = (
                sorted(
                    {s for s in raw_unassessed if isinstance(s, str) and s in _KNOWN_SOURCE_CODES}
                )
                if isinstance(raw_unassessed, list)
                else []
            )
            eligible = entry.get("eligible") is True and claim not in blocked_set
            claims[claim] = {
                "eligible": eligible,
                "missing_sources": missing,
                "unassessed_sources": unassessed,
            }

    out: dict[str, Any] = {
        "status": "ok",
        "sources": sources,
        "blocked_claims": blocked,
        "claims": claims,
        "degraded": bool(blocked) or visibility.get("degraded") is True,
    }
    if invalid_level:
        out["note"] = PERSISTED_VISIBILITY_INVALID_NOTE
    return out


def blocked_claims(
    root: Path,
    *,
    sample_sha256: object,
    report_bytes_sha256: object = None,
) -> dict[str, Any]:
    """Return known claim/source visibility codes from one active report's ``meta.visibility``."""
    report, sha, digest, err = _load_selected_report(
        root,
        sample_sha256=sample_sha256,
        report_bytes_sha256=report_bytes_sha256,
    )
    if err is not None:
        return err
    assert report is not None and sha is not None and digest is not None

    out = project_blocked_claims(report)
    if out.get("status") == "ok":
        out["sample_sha256"] = sha
        out["report_bytes_sha256"] = digest
    return out


def _provider_category(raw_role: object) -> str:
    if raw_role == "edge_delivery":
        return "edge_delivery"
    if raw_role == "hosting_or_network_provider":
        return "hosting_or_network_provider"
    return "unresolved"


def _build_role_profile(category: str, rel_status: str) -> dict[str, Any]:
    role, checklist, identifiers = _PROVIDER_REQUEST_PROFILES[category]
    safe_role = role if role in _KNOWN_PROVIDER_ROLES else "unknown"
    return {
        "category": category,
        "role": safe_role,
        "relationship_status": rel_status if category != "unresolved" else "unknown",
        "evidence_checklist": list(checklist),
        "required_identifiers": list(identifiers),
        "establishes_business_ownership": False,
    }


def _provider_request_guidance(
    request_layer: Mapping[str, Any] | None,
    *,
    request_status: str,
    origin_required: bool,
    origin_status: str,
) -> dict[str, Any]:
    evidence = request_layer.get("evidence") if isinstance(request_layer, Mapping) else None
    evidence_map = evidence if isinstance(evidence, Mapping) else {}
    raw_role = evidence_map.get("provider_role")
    rel_status = _allow(evidence_map.get("relationship_status"), _ALLOWED_RELATIONSHIP_STATUSES)

    if request_status == CLOSURE_FAILED:
        return _build_role_profile("unresolved", "unknown")

    top_category = _provider_category(raw_role)
    if top_category != "unresolved":
        return _build_role_profile(top_category, rel_status)

    raw_per_ip = evidence_map.get("per_ip")
    if isinstance(raw_per_ip, Mapping) and raw_per_ip:
        truncated = False
        partial = False
        seen_pairs: set[tuple[str, str]] = set()
        scanned = 0
        for item in raw_per_ip.values():
            if scanned >= MAX_PER_IP_PROVIDER_ENTRIES:
                truncated = True
                partial = True
                break
            scanned += 1
            if not isinstance(item, Mapping):
                partial = True
                seen_pairs.add(("unresolved", "unknown"))
                continue
            item_category = _provider_category(item.get("provider_role"))
            item_rel = _allow(item.get("relationship_status"), _ALLOWED_RELATIONSHIP_STATUSES)
            if item_category == "unresolved":
                partial = True
                item_rel = "unknown"
            seen_pairs.add((item_category, item_rel))

        resolved_roles = [
            _build_role_profile(cat, rel) for cat, rel in sorted(seen_pairs)
        ]
        known_categories = {cat for cat, _rel in seen_pairs if cat != "unresolved"}
        if len(known_categories) == 1 and not partial and not truncated:
            only_cat = next(iter(known_categories))
            rels = {rel for cat, rel in seen_pairs if cat == only_cat}
            top_rel = next(iter(rels)) if len(rels) == 1 else "unknown"
            out = _build_role_profile(only_cat, top_rel)
        else:
            out = _build_role_profile("unresolved", "unknown")
        out["resolved_roles"] = resolved_roles
        out["resolved_roles_truncated"] = truncated
        out["resolved_roles_partial"] = partial
        return out

    return _build_role_profile("unresolved", "unknown")


def _project_closure_target(index: int, target: Mapping[str, Any]) -> dict[str, Any] | None:
    raw_layers = target.get("layers")
    if not isinstance(raw_layers, Mapping):
        return None

    layers: dict[str, str] = {}
    for name in LAYER_NAMES:
        layer_obj = raw_layers.get(name)
        layer_status = layer_obj.get("status") if isinstance(layer_obj, Mapping) else None
        layers[name] = _allow(layer_status, _ALLOWED_CLOSURE_STATUSES)

    origin = target.get("origin")
    origin_map = origin if isinstance(origin, Mapping) else {}
    origin_required = origin_map.get("required") is True
    origin_status = _allow(origin_map.get("status"), _ALLOWED_ORIGIN_STATUSES)

    raw_gaps = target.get("gaps")
    gaps = (
        sorted({g for g in raw_gaps if isinstance(g, str) and g in _ALLOWED_GAP_CODES})
        if isinstance(raw_gaps, list)
        else []
    )

    raw_request_layer = raw_layers.get("request_target")
    request_layer = raw_request_layer if isinstance(raw_request_layer, Mapping) else None

    return {
        "target_index": index,
        "kind": _allow(target.get("kind"), _ALLOWED_TARGET_KINDS),
        "status": _allow(target.get("status"), _ALLOWED_CLOSURE_STATUSES),
        "layers": layers,
        "origin_required": origin_required,
        "origin_status": origin_status,
        "gaps": gaps,
        "provider_request": _provider_request_guidance(
            request_layer,
            request_status=layers["request_target"],
            origin_required=origin_required,
            origin_status=origin_status,
        ),
    }


def project_five_layer_attribution(report: Mapping[str, Any]) -> dict[str, Any]:
    """Pure projection of five-layer closure statuses and fixed provider checklists."""
    meta = report.get("meta")
    if not isinstance(meta, Mapping):
        return {"status": "unavailable", "reason": "closure targets missing"}
    closure = meta.get("closure")
    if not isinstance(closure, Mapping):
        return {"status": "unavailable", "reason": "closure targets missing"}
    raw_targets = closure.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        return {"status": "unavailable", "reason": "closure targets missing"}

    projected: list[dict[str, Any]] = []
    valid_count = 0
    truncated = False

    for target in raw_targets:
        if not isinstance(target, Mapping):
            continue
        item = _project_closure_target(valid_count, target)
        if item is None:
            continue
        valid_count += 1
        if len(projected) < MAX_CLOSURE_TARGETS:
            projected.append(item)
        else:
            truncated = True

    if valid_count == 0:
        return {"status": "unavailable", "reason": "closure targets missing"}

    return {
        "status": "ok",
        "target_count": valid_count,
        "truncated": truncated,
        "targets": projected,
    }


def five_layer_attribution(
    root: Path,
    *,
    sample_sha256: object,
    report_bytes_sha256: object = None,
) -> dict[str, Any]:
    """Return five-layer closure statuses and fixed provider request guidance for one active report."""
    report, sha, digest, err = _load_selected_report(
        root,
        sample_sha256=sample_sha256,
        report_bytes_sha256=report_bytes_sha256,
    )
    if err is not None:
        return err
    assert report is not None and sha is not None and digest is not None

    out = project_five_layer_attribution(report)
    if out.get("status") == "ok":
        out["sample_sha256"] = sha
        out["report_bytes_sha256"] = digest
    return out

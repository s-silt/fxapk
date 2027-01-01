"""Bounded, read-only projected views over digest-verified archived reports.

Seven pure query helpers (with corpus-bound wrappers) over the local corpus:
- ``evidence_slice``: typed allowlisted metadata for a 16-hex ``evidence_id``.
- ``blocked_claims``: known claim/source visibility codes from ``meta.visibility``,
  with blocked-claim state (unavailable / explicit empty / recognized) and
  per-claim gap provenance; optional bounded compact projection.
- ``five_layer_attribution``: known closure layer statuses and fixed provider
  request guidance from ``meta.closure.targets``.
- ``provider_roles``: catalog providers positively observed per role in
  endpoint attribution layers, matched against the merged offline provider
  catalog; optional filters by provider id / role and compact projection.
  Each provider carries one fixed curated request checklist per observed role
  (edge vs hosting); catalog candidate roles get none.
- ``evidenced_actionability``, ``subpoena_receipts``, and ``decode_provenance``
  (re-exported from :mod:`fxapk_mcp.provenance_views`): bounded, redacted
  projections of evidenced actionability, offline subpoena-return receipt chains,
  and secret-free decode/recipe provenance.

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

from fxapk.core import provider_review as _provider_review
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
MAX_ATTRIBUTED_ENDPOINTS = 10_000
MAX_PROVIDER_OBSERVATIONS = 32
MAX_LABEL_LEN = 160

_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_EVIDENCE_ID_RE = re.compile(r"[0-9a-f]{16}", re.ASCII)
_PROVIDER_ID_RE = re.compile(r"[a-z0-9_]{1,64}", re.ASCII)
_REVIEWED_ON_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)
_UNSAFE_LABEL_RE = re.compile(r"://|@|www\.|[\x00-\x1f]|\+?[0-9][0-9 ()-]{6,}", re.IGNORECASE)
_QUERY_ROLES = frozenset({"edge_provider", "hosting_provider"})
_ROLE_SCOPE = {"edge_provider": "edge_layer_only", "hosting_provider": "hosting_layer_only"}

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

#: Provider catalog API added after fxapk v2.1.0; resolved on demand so older
#: installed cores still start and serve the other four tools.
_CATALOG_API_NAMES = ("load_provider_subpoena_catalog", "catalog_providers", "observed_catalog_roles")
_CATALOG_API_UNAVAILABLE = {
    "status": "unavailable",
    "reason": "installed fxapk core lacks provider catalog API; use a matching fxapk checkout",
}


def _catalog_api() -> tuple[Any, Any, Any] | None:
    """Return the core catalog functions, or ``None`` when the installed core predates them."""
    load_name, providers_name, roles_name = _CATALOG_API_NAMES
    load_catalog: Any = getattr(_provider_review, load_name, None)
    catalog_providers: Any = getattr(_provider_review, providers_name, None)
    observed_roles: Any = getattr(_provider_review, roles_name, None)
    if not (callable(load_catalog) and callable(catalog_providers) and callable(observed_roles)):
        return None
    return (load_catalog, catalog_providers, observed_roles)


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


#: Fixed per-observed-role request checklists for ``provider_roles``; never catalog text.
_OBSERVED_ROLE_CHECKLISTS: dict[str, tuple[str, ...]] = {
    "edge_provider": _EDGE_EVIDENCE_CHECKLIST,
    "hosting_provider": _HOSTING_EVIDENCE_CHECKLIST,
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
    seen_match_keys: set[tuple[str, str, str, str, str, str]] = set()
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
                    projected = _project_evidence_item(collection, item)
                    status_map = projected["status"]
                    match_key = (
                        projected["collection"],
                        projected["source"],
                        projected["evidence_scope"],
                        status_map["structure_status"],
                        status_map["reference_status"],
                        status_map["reachability"],
                    )
                    if match_key in seen_match_keys:
                        continue
                    if len(matches) < MAX_EVIDENCE_MATCHES:
                        seen_match_keys.add(match_key)
                        matches.append(projected)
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

    reviewed: list[dict[str, Any]] = []
    if not scan_truncated:
        from inspect import signature

        from fxapk.core.lead_review import compact, review_leads

        can_match = "match_evidence_id" in signature(review_leads).parameters
        review = review_leads(dict(report), match_evidence_id=eid) if can_match else review_leads(dict(report))
        truncated = truncated or bool(review["omitted"])
        for row in review["items"]:
            if not can_match:
                truncated = truncated or bool(row["sources_omitted"])
                if not any(source["evidence_id"] == eid for source in row["sources"]):
                    continue
            if len(reviewed) >= MAX_EVIDENCE_MATCHES:
                truncated = True
                break
            reviewed.append(compact(row))
    return {
        **({"lead_review": reviewed} if reviewed else {}),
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


def _valid_compact(value: object) -> bool | None:
    if value is None:
        return False
    return value if isinstance(value, bool) else None


def project_blocked_claims(report: Mapping[str, Any], *, compact: bool = False) -> dict[str, Any]:
    """Pure projection of known claim/source visibility codes from ``meta.visibility``.

    ``blocked_claims_state`` distinguishes a missing ``blocked_claims`` key
    (``unavailable``), an explicit valid empty list (``explicit_empty``), a list
    with at least one known code (``recognized``) and a list holding only
    unknown codes (``unrecognized_only``). ``gap_provenance`` records, per
    recognized blocked claim, whether it was persisted in the report or added by
    the saved-Java receipt conflict downgrade, plus its known source gaps.
    """
    meta = report.get("meta")
    if not isinstance(meta, Mapping):
        return {"status": "unavailable", "reason": "visibility metadata missing"}
    saved = meta.get("visibility")
    if saved is None:
        return {"status": "unavailable", "reason": "visibility metadata missing"}

    visibility = project_saved_java_visibility(meta if isinstance(meta, dict) else dict(meta))
    if not isinstance(visibility, dict) or not persisted_visibility_containers_valid(visibility):
        return {"status": "unavailable", "reason": PERSISTED_VISIBILITY_INVALID_NOTE}

    blocked_key_present = "blocked_claims" in visibility
    raw_sources = visibility.get("sources")
    raw_blocked = visibility.get("blocked_claims", [])
    if not isinstance(raw_sources, Mapping) or not isinstance(raw_blocked, list):
        return {"status": "unavailable", "reason": "visibility metadata incomplete"}
    raw_persisted = saved.get("blocked_claims") if isinstance(saved, Mapping) else None
    persisted_known = (
        {c for c in raw_persisted if isinstance(c, str) and c in _KNOWN_CLAIM_CODES}
        if isinstance(raw_persisted, list)
        else set()
    )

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
    unrecognized_count = len(
        {repr(c) for c in raw_blocked if not (isinstance(c, str) and c in _KNOWN_CLAIM_CODES)}
    )
    if not blocked_key_present:
        blocked_state = "unavailable"
    elif not raw_blocked:
        blocked_state = "explicit_empty"
    elif blocked:
        blocked_state = "recognized"
    else:
        blocked_state = "unrecognized_only"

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
                sorted({s for s in raw_unassessed if isinstance(s, str) and s in _KNOWN_SOURCE_CODES})
                if isinstance(raw_unassessed, list)
                else []
            )
            eligible = (
                entry.get("eligible") is True
                and claim not in blocked_set
                and not missing
                and not unassessed
            )
            claims[claim] = {
                "eligible": eligible,
                "missing_sources": missing,
                "unassessed_sources": unassessed,
            }

    gap_provenance: list[dict[str, Any]] = []
    for claim in blocked:
        detail = claims.get(claim)
        item: dict[str, Any] = {
            "claim": claim,
            "provenance": "persisted" if claim in persisted_known else "saved_java_conflict",
            "claim_detail": "present" if detail is not None else "absent",
            "missing_sources": detail["missing_sources"] if detail else [],
        }
        if not compact:
            item["unassessed_sources"] = detail["unassessed_sources"] if detail else []
        gap_provenance.append(item)

    out: dict[str, Any] = {
        "status": "ok",
        "blocked_claims": blocked,
        "blocked_claims_state": blocked_state,
        "unrecognized_blocked_count": unrecognized_count,
        "gap_provenance": gap_provenance,
        "degraded": bool(blocked) or visibility.get("degraded") is True,
    }
    if compact:
        out["compact"] = True
    else:
        out["sources"] = sources
        out["claims"] = claims
    if invalid_level:
        out["note"] = PERSISTED_VISIBILITY_INVALID_NOTE
    return out


def _attach_offline_model_review(out: dict[str, Any], report: dict[str, Any]) -> None:
    """Attach the shared advisory projection when the core provides it."""
    try:
        from fxapk.report.digest import project_offline_model_review
    except ImportError:
        return
    if review := project_offline_model_review(report):
        out["offline_model_review"] = review


def blocked_claims(
    root: Path,
    *,
    sample_sha256: object,
    report_bytes_sha256: object = None,
    compact: object = None,
) -> dict[str, Any]:
    """Return known claim/source visibility codes from one active report's ``meta.visibility``."""
    compact_flag = _valid_compact(compact)
    if compact_flag is None:
        return {"status": "invalid_query", "reason": "invalid compact"}
    report, sha, digest, err = _load_selected_report(
        root,
        sample_sha256=sample_sha256,
        report_bytes_sha256=report_bytes_sha256,
    )
    if err is not None:
        return err
    assert report is not None and sha is not None and digest is not None

    out = project_blocked_claims(report, compact=compact_flag)
    if out.get("status") == "ok":
        out["sample_sha256"] = sha
        out["report_bytes_sha256"] = digest
        _attach_offline_model_review(out, report)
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
    gap_set = (
        {g for g in raw_gaps if isinstance(g, str) and g in _ALLOWED_GAP_CODES}
        if isinstance(raw_gaps, list)
        else set()
    )
    target_status = _allow(target.get("status"), _ALLOWED_CLOSURE_STATUSES)
    if origin_required and origin_status != CLOSURE_COMPLETE:
        gap_set.add("origin")
        if target_status == CLOSURE_COMPLETE:
            target_status = CLOSURE_PARTIAL
    gaps = sorted(gap_set)

    raw_request_layer = raw_layers.get("request_target")
    request_layer = raw_request_layer if isinstance(raw_request_layer, Mapping) else None

    return {
        "target_index": index,
        "kind": _allow(target.get("kind"), _ALLOWED_TARGET_KINDS),
        "status": target_status,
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
        _attach_offline_model_review(out, report)
    return out


def _safe_label(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > MAX_LABEL_LEN or _UNSAFE_LABEL_RE.search(text):
        return None
    return text


def _observed_role_checklists(observed_roles: set[str]) -> list[dict[str, Any]]:
    """One fixed curated checklist per positively observed role; candidates get none."""
    return [
        {
            "role": role,
            "basis": "observed_role",
            "role_scope": _ROLE_SCOPE[role],
            "evidence_checklist": list(_OBSERVED_ROLE_CHECKLISTS[role]),
            "required_identifiers": list(_REQUIRED_IDENTIFIERS),
            "establishes_business_ownership": False,
        }
        for role in sorted(observed_roles)
        if role in _OBSERVED_ROLE_CHECKLISTS
    ]


def _project_catalog_entry(entry: Mapping[str, Any], *, compact: bool) -> dict[str, Any]:
    """Catalog intake facts only: never contacts, URLs, keywords or legal entities.

    ``catalog_candidate_roles`` are roles the provider *may* take; they are not
    observations. ``intake_status`` and reference ``kind``/``reviewed_on`` describe
    the offline public reference, never a verified intake channel or legal authority.
    """
    refs: list[dict[str, str]] = []
    for ref in entry.get("references") or []:
        if not isinstance(ref, Mapping):
            continue
        reviewed = ref.get("reviewed_on")
        kind = ref.get("kind")
        proj = {
            "kind": kind if kind in {"law_enforcement_guidelines", "public_policy"} else "public_policy",
            "reviewed_on": reviewed if isinstance(reviewed, str) and _REVIEWED_ON_RE.fullmatch(reviewed) else "unknown",
        }
        if not compact:
            proj["publisher"] = _safe_label(ref.get("publisher")) or "unknown"
            proj["title"] = _safe_label(ref.get("title")) or "unknown"
        refs.append(proj)
    status = entry.get("intake_status")
    out: dict[str, Any] = {
        "provider_id": entry["provider_id"],
        "catalog_candidate_roles": [r for r in entry.get("roles") or [] if r in _QUERY_ROLES],
        "intake_status": status if status == "verified_official" and refs else "unverified_lead",
        "references": refs,
    }
    if not compact:
        out["name"] = _safe_label(entry.get("name")) or entry["provider_id"]
        market = entry.get("market")
        out["market"] = market if market in {"domestic", "international"} else "unknown"
    return out


def project_provider_roles(
    report: Mapping[str, Any],
    *,
    catalog_entries: list[dict[str, Any]],
    role: str | None = None,
    provider_id: str | None = None,
    compact: bool = False,
) -> dict[str, Any]:
    """Pure projection of catalog providers positively observed per endpoint attribution.

    Uses the core ``observed_catalog_roles`` (own-layer name match only). An edge
    observation never implies hosting/origin; a hosting observation is the
    hosting layer, not a verified origin; neither establishes the operator.
    Endpoints with attribution but no observed catalog provider stay ``unknown``.
    """
    api = _catalog_api()
    if api is None:
        return dict(_CATALOG_API_UNAVAILABLE)
    observed_catalog_roles = api[2]
    endpoints = report.get("endpoints")
    if not isinstance(endpoints, list):
        return {"status": "unavailable", "reason": "endpoint attribution missing"}

    entries = [
        e for e in catalog_entries
        if e.get("roles") and (provider_id is None or e.get("provider_id") == provider_id)
    ]
    by_id = {e["provider_id"]: e for e in entries}
    scan_truncated = len(endpoints) > MAX_ATTRIBUTED_ENDPOINTS
    attributed = 0
    unobserved = 0
    total = 0
    truncated = False
    observations: list[dict[str, Any]] = []
    seen_providers: dict[str, dict[str, Any]] = {}

    for index, ep in enumerate(endpoints[:MAX_ATTRIBUTED_ENDPOINTS]):
        if not isinstance(ep, Mapping):
            continue
        enrichment = ep.get("enrichment")
        att = enrichment.get("attribution") if isinstance(enrichment, Mapping) else None
        if not isinstance(att, Mapping):
            continue
        attributed += 1
        kind = _allow(ep.get("kind"), _ALLOWED_TARGET_KINDS)
        hit = False
        for entry in entries:
            for observed in observed_catalog_roles(entry, att):
                if role is not None and observed != role:
                    continue
                hit = True
                total += 1
                pid = entry["provider_id"]
                summary = seen_providers.setdefault(pid, {"roles": set(), "endpoint_indices": set()})
                summary["roles"].add(observed)
                summary["endpoint_indices"].add(index)
                if compact:
                    continue
                if len(observations) >= MAX_PROVIDER_OBSERVATIONS:
                    truncated = True
                    continue
                observations.append(
                    {
                        "endpoint_index": index,
                        "endpoint_kind": kind,
                        "provider_id": pid,
                        "observed_role": observed,
                        "role_scope": _ROLE_SCOPE[observed],
                        "basis": "observed_attribution_layer",
                    }
                )
        if not hit:
            unobserved += 1

    if attributed == 0:
        return {"status": "unavailable", "reason": "endpoint attribution missing"}

    ordered = sorted(seen_providers)
    if compact and len(ordered) > MAX_PROVIDER_OBSERVATIONS:
        truncated = True
        ordered = ordered[:MAX_PROVIDER_OBSERVATIONS]
    truncated = truncated or scan_truncated
    out: dict[str, Any] = {
        "status": "partial" if truncated else "ok",
        "attributed_endpoint_count": attributed,
        "unobserved_endpoint_count": unobserved,
        "observation_count": total,
        "truncated": truncated,
        "establishes_origin": False,
        "establishes_operator": False,
        "providers": [
            {
                **_project_catalog_entry(by_id[pid], compact=compact),
                "observed_roles": sorted(seen_providers[pid]["roles"]),
                "endpoint_count": len(seen_providers[pid]["endpoint_indices"]),
                "request_checklists": _observed_role_checklists(seen_providers[pid]["roles"]),
            }
            for pid in ordered
        ],
    }
    if compact:
        out["compact"] = True
    else:
        out["observations"] = observations
    return out


def provider_roles(
    root: Path,
    *,
    sample_sha256: object,
    report_bytes_sha256: object = None,
    role: object = None,
    provider_id: object = None,
    compact: object = None,
) -> dict[str, Any]:
    """Return catalog providers observed per role in one active report's endpoint attribution."""
    if role is not None and not (isinstance(role, str) and role in _QUERY_ROLES):
        return {"status": "invalid_query", "reason": "invalid role"}
    if provider_id is not None and not (
        isinstance(provider_id, str) and _PROVIDER_ID_RE.fullmatch(provider_id)
    ):
        return {"status": "invalid_query", "reason": "invalid provider_id"}
    compact_flag = _valid_compact(compact)
    if compact_flag is None:
        return {"status": "invalid_query", "reason": "invalid compact"}

    api = _catalog_api()
    if api is None:
        return dict(_CATALOG_API_UNAVAILABLE)
    load_provider_subpoena_catalog, catalog_providers, _ = api
    catalog = load_provider_subpoena_catalog()
    if catalog.get("load_error"):
        return {"status": "unavailable", "reason": "provider catalog unavailable"}
    entries = catalog_providers(catalog)
    if provider_id is not None and not any(
        e.get("provider_id") == provider_id and e.get("roles") for e in entries
    ):
        return {"status": "invalid_query", "reason": "unknown provider_id"}

    report, sha, digest, err = _load_selected_report(
        root,
        sample_sha256=sample_sha256,
        report_bytes_sha256=report_bytes_sha256,
    )
    if err is not None:
        return err
    assert report is not None and sha is not None and digest is not None

    out = project_provider_roles(
        report,
        catalog_entries=entries,
        role=role,
        provider_id=provider_id,
        compact=compact_flag,
    )
    if out.get("status") in {"ok", "partial"}:
        out["sample_sha256"] = sha
        out["report_bytes_sha256"] = digest
    return out


from fxapk_mcp.provenance_views import (  # noqa: E402
    decode_provenance as decode_provenance,
    evidenced_actionability as evidenced_actionability,
    project_decode_provenance as project_decode_provenance,
    project_evidenced_actionability as project_evidenced_actionability,
    project_subpoena_receipts as project_subpoena_receipts,
    subpoena_receipts as subpoena_receipts,
)

"""Bounded, read-only projected views for actionability, subpoena receipts, and decode provenance.

Three pure query helpers (plus corpus-bound wrappers) over digest-verified
archived reports under the startup corpus root:
- ``evidenced_actionability``: deterministic evidenced investigative readiness
  from ``fxapk.core.provider_review.assess_evidenced_actionability`` using
  ``evidence_values="omit"`` and closed token allowlists. Never scores ownership
  likelihood, asserts operator identity, or returns raw target/recipient text.
- ``subpoena_receipts``: fail-closed read-only projection of
  ``meta.subpoena_return_chain`` via ``fxapk.core.subpoena_return``. At this
  report-only boundary, local bytes, report bindings, direct scope, and
  independent authentication are never trusted as verified; raw IDs, custody
  refs, paths, target values, and recipient/evidence text are omitted.
- ``decode_provenance``: non-secret provenance projection of
  ``meta.control_chains`` and ``meta.crypto_recipe`` (digests, closed-enum
  decode steps, algorithm shapes, attribution/truncation flags, and gap codes).
  Never returns keys, IVs, AAD, plaintext, URLs, member paths, or backend values.
"""

from __future__ import annotations

import importlib
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from fxapk.core import appcrypto as _appcrypto
from fxapk.core import infra as _infra
from fxapk.core import provider_review as _provider_review
from fxapk.core.evidence_scope import serialized_has_case_evidence
from fxapk.core.framework_decode_provenance import project_static_framework_receipts
from fxapk.core.models import EvidenceScope

MAX_ACTIONABILITY_SCAN = 10_000
MAX_ACTIONABILITY_TARGETS = 32
MAX_RECEIPT_RETURNS = 32
MAX_RECEIPT_HOPS_PER_RETURN = 32
MAX_DECODE_CHAINS_SCAN = 10_000
MAX_DECODE_CHAINS = 32
MAX_DECODE_STEPS = 16
MAX_DECODE_RECIPES = 16

_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_HAR_POINTER_RE = re.compile(r"/log/entries/(?:0|[1-9][0-9]{0,5})", re.ASCII)

_ACTIONABILITY_TIER_ORDER = (
    "blocked",
    "insufficient_evidence",
    "review_required",
    "actionable_draft_ready",
)
_ALLOWED_ACTIONABILITY_TIERS = frozenset(_ACTIONABILITY_TIER_ORDER)
_ALLOWED_TARGET_KINDS = frozenset({"url", "domain", "ip"})
_ALLOWED_RECEIPT_TARGET_KINDS = frozenset({"domain", "ip"})

_JURISDICTION_MAP: dict[str, str] = {
    "国内": "domestic",
    "国外": "foreign",
    "未知": "unknown",
    "domestic": "domestic",
    "foreign": "foreign",
    "unknown": "unknown",
}

_ALLOWED_ACTIONABILITY_SIGNALS = frozenset(
    {
        "reported_role_hint:resource_holder",
        "reported_role_hint:origin_network",
        "reported_role_hint:hosting_provider",
        "reported_role_hint:edge_provider",
        "storage_address_convention",
        "suffix_product_role:cdn",
        "suffix_product_role:waf",
        "suffix_product_role:object_storage",
        "cdn_edge_indicator",
        "infrastructure_jurisdiction:domestic",
        "infrastructure_jurisdiction:foreign",
        "catalog_intake:verified_official",
        "catalog_intake:unverified_lead",
        "explicit_request_scope",
    }
)

_ALLOWED_ACTIONABILITY_GATES = frozenset(
    {
        "redacted_cloud_credential_marker",
        "service_operator_not_inferred",
        "missing_or_invalid_target",
        "attribution_target_unbound",
        "address_convention_not_ownership",
        "missing_recipient_or_evidence_scope",
        "subpoena_hop_reported_for_review",
        "return_not_independently_authenticated",
        "digest_integrity_not_authenticity",
        "edge_only_origin_unresolved",
        "intake_channel_requires_manual_verification",
        "recipient_role_requires_admitted_evidence",
    }
)

_ALLOWED_ISSUING_ROLES = frozenset(
    {
        "edge_provider",
        "hosting_provider",
        "resource_holder",
        "origin_network",
        "dns_operator",
        "registrar",
        "payment_provider",
        "im_provider",
        "sms_provider",
    }
)
_QUERY_RECEIPT_HOP_STATUSES = frozenset({"pending", "resolved", "closed_no_lead"})
_ALLOWED_RECEIPT_HOP_STATUSES = frozenset({"pending", "resolved", "closed_no_lead", "invalid"})
_RECEIPT_HOP_STATUS_ORDER = ("pending", "resolved", "closed_no_lead", "invalid")
_ALLOWED_EVIDENCE_SCOPES = frozenset(scope.value for scope in EvidenceScope)

_ALLOWED_DECODE_STEPS = frozenset(
    {"gzip", "zlib", "raw-deflate", "base64", "hex", "aes", "doh-txt", "html-peel", "json", "text"}
)
_ALLOWED_CRYPTO_ALGOS = frozenset({"AES", "DES", "3DES"})
_ALLOWED_CRYPTO_MODES = frozenset({"CFB", "CBC", "ECB", "GCM", "CTR", "OFB"})
_ALLOWED_KEY_ENCODINGS = frozenset({"utf8", "hex", "base64"})
_ALLOWED_PAYLOAD_ENCODINGS = frozenset({"base64", "hex", "auto", "raw"})
_ALLOWED_IV_DERIVES = frozenset({"md5(key+ts)[:16]", "fixed", "same_as_key", "none"})
_ALLOWED_GCM_TAG_BITS = frozenset({96, 104, 112, 120, 128})
_ALLOWED_RECIPE_ORIGINS = frozenset({"cryptojs", "javax.crypto.Cipher"})
_ALLOWED_RECIPE_SOURCE_KINDS = frozenset(
    {"js", "java", "kotlin", "jadx", "decompiler_output", "apk_entry"}
)
_ALLOWED_TIMESTAMP_SOURCES = frozenset({"caller_supplied", "default_not_observed"})
_ALLOWED_DECODE_GAPS = frozenset(
    {
        "undecoded",
        "not_archived",
        "field_path_unavailable",
        "material_incomplete",
        "recipe_input_defaulted",
        "recipe_attribution_non_unique",
        "explicit_recipe_not_applied",
        "multiple_recipes_applied",
        "recipes_truncated",
        "config_enumeration_budget",
        "sample_context_incomplete",
        "consumer_unbound_no_jadx",
        "runtime_binding_unavailable",
        "ambiguous_decode",
        "ambiguous_provenance",
        "budget_exhausted",
        "invalid_authentication_recipe",
        "invalid_raw_deflate",
        "input_over_cap",
        "empty_or_invalid_input",
        "doh_status_nonzero",
        "doh_truncated",
        "doh_no_txt_question",
        "doh_no_txt_answer",
        "doh_malformed_question",
        "doh_malformed_answer",
        "doh_invalid_txt",
        "doh_nested_envelope",
    }
)

_ACTIONABILITY_API_UNAVAILABLE = {
    "status": "unavailable",
    "reason": "installed fxapk core lacks evidenced actionability API; use a matching fxapk checkout",
}
_SUBPOENA_RETURN_API_UNAVAILABLE = {
    "status": "unavailable",
    "reason": "installed fxapk core lacks subpoena return API; use a matching fxapk checkout",
}

_LEAD_CATEGORY_TO_KIND = {
    "DOMAIN": "domain",
    "IP": "ip",
    "URL": "url",
}


def _allow(value: object, allowed: frozenset[str], default: str = "unknown") -> str:
    return value if isinstance(value, str) and value in allowed else default


def _canonical_sha256(value: object) -> str | None:
    if isinstance(value, str) and _SHA256_RE.fullmatch(value):
        return value
    return None


def _valid_opt_bool(value: object) -> bool | None:
    if value is None:
        return False
    return value if isinstance(value, bool) else None


def _never_redacted(_value: object) -> bool:
    return False


def _actionability_api() -> tuple[Any, Any, Any] | None:
    """Resolve core actionability and catalog helpers; None on older cores."""
    assess: Any = getattr(_provider_review, "assess_evidenced_actionability", None)
    load_catalog: Any = getattr(_provider_review, "load_provider_subpoena_catalog", None)
    if not (callable(assess) and callable(load_catalog)):
        return None
    try:
        leads_mod = importlib.import_module("fxapk.core.leads")
    except ImportError:
        is_redacted: Any = _never_redacted
    else:
        raw_fn = getattr(leads_mod, "is_redacted_cloud_provider_credential_value", None)
        is_redacted = raw_fn if callable(raw_fn) else _never_redacted
    return (assess, load_catalog, is_redacted)


def _subpoena_return_api() -> tuple[str, str, Any] | None:
    """Resolve core subpoena-return projection helpers; None on older cores."""
    try:
        mod = importlib.import_module("fxapk.core.subpoena_return")
    except ImportError:
        return None
    chain_key = getattr(mod, "CHAIN_META_KEY", None)
    schema_ver = getattr(mod, "SCHEMA_VERSION", None)
    project_fn = getattr(mod, "project_subpoena_chain", None)
    if not (isinstance(chain_key, str) and isinstance(schema_ver, str) and callable(project_fn)):
        return None
    return (chain_key, schema_ver, project_fn)


def _target_lookup_key(kind: object, value: object) -> tuple[str, str] | None:
    if not isinstance(kind, str) or not isinstance(value, str) or not value.strip():
        return None
    norm_kind = kind.strip().lower()
    if norm_kind in {"domain", "ip"}:
        try:
            key = _infra.match_key(norm_kind, value.strip())
        except (TypeError, ValueError):
            return None
        return (norm_kind, key) if key else None
    if norm_kind == "url":
        return ("url", value.strip())
    return None


def _direct_refs(row: Mapping[str, Any], field: str) -> bool:
    scope = row.get("scope")
    refs = row.get(field)
    return (
        (scope is None or scope == EvidenceScope.CASE_EVIDENCE.value)
        and isinstance(refs, list)
        and serialized_has_case_evidence({field: refs[:MAX_ACTIONABILITY_SCAN]}, field)
    )


def _project_actionability_item(
    index: int,
    source_collection: str,
    assessed: Mapping[str, Any],
) -> dict[str, Any]:
    raw_tier = assessed.get("actionability")
    tier = _allow(raw_tier, _ALLOWED_ACTIONABILITY_TIERS, default="insufficient_evidence")
    # Fail closed: never claim draft readiness if invariant flags are not strictly upheld.
    if tier == "actionable_draft_ready" and (
        assessed.get("ownership_likelihood_scored") is not False
        or assessed.get("operator_identity_asserted") is not False
        or assessed.get("requires_human_authorization") is not True
        or assessed.get("automatic_provider_contact") is not False
    ):
        tier = "review_required"

    raw_juris = assessed.get("jurisdiction_candidate")
    jurisdiction = (
        _JURISDICTION_MAP.get(raw_juris, "unknown") if isinstance(raw_juris, str) else "unknown"
    )

    raw_signals = assessed.get("signals")
    signals = (
        sorted({s for s in raw_signals if isinstance(s, str) and s in _ALLOWED_ACTIONABILITY_SIGNALS})
        if isinstance(raw_signals, list)
        else []
    )
    raw_gates = assessed.get("review_gates")
    gates_set = (
        {g for g in raw_gates if isinstance(g, str) and g in _ALLOWED_ACTIONABILITY_GATES}
        if isinstance(raw_gates, list)
        else set()
    )
    gates_set.add("service_operator_not_inferred")

    return {
        "target_index": index,
        "source_collection": source_collection,
        "target_kind": _allow(assessed.get("target_kind"), _ALLOWED_TARGET_KINDS),
        "actionability": tier,
        "jurisdiction_candidate": jurisdiction,
        "signals": signals,
        "review_gates": sorted(gates_set),
        "evidenced_signal_count": len(signals),
        "ownership_likelihood_scored": False,
        "operator_identity_asserted": False,
        "requires_human_authorization": True,
        "automatic_provider_contact": False,
    }


def project_evidenced_actionability(
    report: Mapping[str, Any],
    *,
    catalog: Mapping[str, Any] | None = None,
    actionability: str | None = None,
    compact: bool = False,
) -> dict[str, Any]:
    """Pure allowlist-only projection of evidenced investigative actionability."""
    api = _actionability_api()
    if api is None:
        return dict(_ACTIONABILITY_API_UNAVAILABLE)
    assess_fn, load_catalog, is_redacted_cred = api

    resolved_catalog: Mapping[str, Any]
    if catalog is None:
        loaded = load_catalog()
        if not isinstance(loaded, Mapping) or loaded.get("load_error"):
            return {"status": "unavailable", "reason": "provider catalog unavailable"}
        resolved_catalog = loaded
    else:
        resolved_catalog = catalog

    endpoints_by_key: dict[tuple[str, str], Mapping[str, Any]] = {}
    raw_endpoints = report.get("endpoints")
    endpoints_scan_truncated = False
    if isinstance(raw_endpoints, list):
        if len(raw_endpoints) > MAX_ACTIONABILITY_SCAN:
            endpoints_scan_truncated = True
        for ep in raw_endpoints[:MAX_ACTIONABILITY_SCAN]:
            if not isinstance(ep, Mapping):
                continue
            key = _target_lookup_key(ep.get("kind"), ep.get("value"))
            enr = ep.get("enrichment")
            if (
                key is not None and isinstance(enr, Mapping)
                and key not in endpoints_by_key and _direct_refs(ep, "evidences")
            ):
                endpoints_by_key[key] = enr

    leads_by_key: dict[tuple[str, str], Mapping[str, Any]] = {}
    blocked_cred_leads: list[Mapping[str, Any]] = []
    raw_leads = report.get("leads")
    leads_scan_truncated = False
    if isinstance(raw_leads, list):
        if len(raw_leads) > MAX_ACTIONABILITY_SCAN:
            leads_scan_truncated = True
        for lead in raw_leads[:MAX_ACTIONABILITY_SCAN]:
            if not isinstance(lead, Mapping):
                continue
            val = lead.get("value")
            if isinstance(val, str) and is_redacted_cred(val):
                blocked_cred_leads.append(lead)
                continue
            cat = str(lead.get("category") or "").strip().upper()
            mapped_kind = _LEAD_CATEGORY_TO_KIND.get(cat)
            if mapped_kind is not None:
                key = _target_lookup_key(mapped_kind, val)
                if key is not None and key not in leads_by_key and _direct_refs(lead, "source_refs"):
                    leads_by_key[key] = lead

    candidates: list[tuple[str, dict[str, Any], Mapping[str, Any] | None]] = []
    scan_truncated = leads_scan_truncated or endpoints_scan_truncated

    meta = report.get("meta")
    closure = meta.get("closure") if isinstance(meta, Mapping) else None
    raw_closure_targets = closure.get("targets") if isinstance(closure, Mapping) else None

    if isinstance(raw_closure_targets, list) and any(
        isinstance(t, Mapping) for t in raw_closure_targets[:MAX_ACTIONABILITY_SCAN]
    ):
        if len(raw_closure_targets) > MAX_ACTIONABILITY_SCAN:
            scan_truncated = True
        for target in raw_closure_targets[:MAX_ACTIONABILITY_SCAN]:
            if not isinstance(target, Mapping):
                continue
            val = (
                target.get("value")
                if "value" in target
                else (
                    target.get("target_value")
                    if "target_value" in target
                    else target.get("target")
                )
            )
            item: dict[str, Any] = {
                "kind": target.get("kind"),
                "value": val,
            }
            if isinstance(target.get("layers"), Mapping):
                item["layers"] = target["layers"]
            key = _target_lookup_key(target.get("kind"), val)
            lead_row = leads_by_key.get(key) if key is not None else None
            direct_target = _direct_refs(target, "evidences")
            for field in ("where_to_request", "provider_hint", "evidence_to_obtain"):
                if direct_target and field in target:
                    item[field] = target[field]
                elif direct_target and lead_row is not None and field in lead_row:
                    item[field] = lead_row[field]
            enr = target.get("enrichment")
            enr_map = (
                enr
                if isinstance(enr, Mapping) and direct_target
                else (endpoints_by_key.get(key) if key is not None and direct_target else None)
            )
            candidates.append(("closure_targets", item, enr_map))
    elif isinstance(raw_endpoints, list) and any(
        isinstance(ep, Mapping) for ep in raw_endpoints[:MAX_ACTIONABILITY_SCAN]
    ):
        if len(raw_endpoints) > MAX_ACTIONABILITY_SCAN:
            scan_truncated = True
        for ep in raw_endpoints[:MAX_ACTIONABILITY_SCAN]:
            if not isinstance(ep, Mapping):
                continue
            item = {"kind": ep.get("kind"), "value": ep.get("value")}
            key = _target_lookup_key(ep.get("kind"), ep.get("value"))
            lead_row = leads_by_key.get(key) if key is not None else None
            if lead_row is not None and _direct_refs(ep, "evidences"):
                for field in ("where_to_request", "provider_hint", "evidence_to_obtain"):
                    if field in lead_row:
                        item[field] = lead_row[field]
            enr = ep.get("enrichment")
            candidates.append(
                ("endpoints", item, enr if isinstance(enr, Mapping) and _direct_refs(ep, "evidences") else None)
            )
    elif isinstance(raw_leads, list):
        for lead in raw_leads[:MAX_ACTIONABILITY_SCAN]:
            if not isinstance(lead, Mapping):
                continue
            val = lead.get("value")
            if isinstance(val, str) and is_redacted_cred(val):
                continue
            cat = str(lead.get("category") or "").strip().upper()
            mapped_kind = _LEAD_CATEGORY_TO_KIND.get(cat)
            if mapped_kind is None:
                continue
            item = {"kind": mapped_kind, "value": val}
            if _direct_refs(lead, "source_refs"):
                for field in ("where_to_request", "provider_hint", "evidence_to_obtain"):
                    if field in lead:
                        item[field] = lead[field]
            candidates.append(("leads", item, None))

    # Always include redacted cloud credential markers so blocked items stay visible.
    for lead in blocked_cred_leads:
        if len(candidates) >= MAX_ACTIONABILITY_SCAN:
            scan_truncated = True
            break
        candidates.append(
            ("leads", {"kind": "unknown", "value": lead.get("value")}, None)
        )

    if not candidates:
        return {"status": "unavailable", "reason": "actionability targets missing"}

    counts_by_tier: dict[str, int] = {tier: 0 for tier in _ACTIONABILITY_TIER_ORDER}
    projected: list[dict[str, Any]] = []
    matched_count = 0
    truncated = False

    for idx, (source_collection, target_input, enr_map) in enumerate(candidates):
        assessed = assess_fn(
            target_input,
            enrichment=enr_map,
            catalog=resolved_catalog,
            evidence_values="omit",
        )
        row = _project_actionability_item(idx, source_collection, assessed)
        counts_by_tier[row["actionability"]] += 1
        if actionability is not None and row["actionability"] != actionability:
            continue
        matched_count += 1
        if compact:
            continue
        if len(projected) < MAX_ACTIONABILITY_TARGETS:
            projected.append(row)
        else:
            truncated = True

    truncated = truncated or scan_truncated
    out: dict[str, Any] = {
        "status": "partial" if truncated else "ok",
        "scanned_target_count": len(candidates),
        "target_count": matched_count,
        "truncated": truncated,
        "counts_by_tier": counts_by_tier,
        "ownership_likelihood_scored": False,
        "operator_identity_asserted": False,
        "requires_human_authorization": True,
        "automatic_provider_contact": False,
    }
    if actionability is not None:
        out["filter_actionability"] = actionability
    if compact:
        out["compact"] = True
    else:
        out["targets"] = projected
    return out


def evidenced_actionability(
    root: Path,
    *,
    sample_sha256: object,
    report_bytes_sha256: object = None,
    actionability: object = None,
    compact: object = None,
) -> dict[str, Any]:
    """Return bounded, redacted evidenced actionability for one active report."""
    from fxapk_mcp.report_views import _load_selected_report

    if actionability is not None and not (
        isinstance(actionability, str) and actionability in _ALLOWED_ACTIONABILITY_TIERS
    ):
        return {"status": "invalid_query", "reason": "invalid actionability"}
    actionability_filter: str | None = actionability if isinstance(actionability, str) else None
    compact_flag = _valid_opt_bool(compact)
    if compact_flag is None:
        return {"status": "invalid_query", "reason": "invalid compact"}

    api = _actionability_api()
    if api is None:
        return dict(_ACTIONABILITY_API_UNAVAILABLE)
    load_catalog = api[1]
    catalog = load_catalog()
    if not isinstance(catalog, Mapping) or catalog.get("load_error"):
        return {"status": "unavailable", "reason": "provider catalog unavailable"}

    report, sha, digest, err = _load_selected_report(
        root,
        sample_sha256=sample_sha256,
        report_bytes_sha256=report_bytes_sha256,
    )
    if err is not None:
        return err
    assert report is not None and sha is not None and digest is not None

    out = project_evidenced_actionability(
        report,
        catalog=catalog,
        actionability=actionability_filter,
        compact=compact_flag,
    )
    if out.get("status") in {"ok", "partial"}:
        out["sample_sha256"] = sha
        out["report_bytes_sha256"] = digest
    return out


def project_subpoena_receipts(
    report: Mapping[str, Any],
    *,
    hop_status: str | None = None,
    compact: bool = False,
) -> dict[str, Any]:
    """Fail-closed, allowlist-only projection of ``meta.subpoena_return_chain``."""
    api = _subpoena_return_api()
    if api is None:
        return dict(_SUBPOENA_RETURN_API_UNAVAILABLE)
    chain_meta_key, schema_version, project_subpoena_chain = api

    meta = report.get("meta")
    if not isinstance(meta, Mapping) or chain_meta_key not in meta:
        return {"status": "unavailable", "reason": "subpoena return chain missing"}

    env = project_subpoena_chain(report)
    if not isinstance(env, Mapping):
        return {"status": "unavailable", "reason": "subpoena return chain malformed"}
    if env.get("projection_malformed") is True:
        return {"status": "unavailable", "reason": "subpoena return chain malformed"}

    upstream_truncated = env.get("projection_truncated") is True
    raw_returns = env.get("returns")
    if not isinstance(raw_returns, list):
        return {"status": "unavailable", "reason": "subpoena return chain malformed"}

    counts_by_hop_status: dict[str, int] = {st: 0 for st in _RECEIPT_HOP_STATUS_ORDER}
    total_hops = 0
    matched_hops = 0
    pending_hops = 0
    projected_returns: list[dict[str, Any]] = []
    truncated = upstream_truncated

    for r_idx, rec in enumerate(raw_returns):
        if not isinstance(rec, Mapping):
            continue
        raw_hops = rec.get("hops")
        hop_list = raw_hops if isinstance(raw_hops, list) else []
        rec_hops_projected: list[dict[str, Any]] = []
        rec_hops_truncated = False

        for h_idx, hop in enumerate(hop_list):
            if not isinstance(hop, Mapping):
                continue
            total_hops += 1
            st = _allow(hop.get("status"), _ALLOWED_RECEIPT_HOP_STATUSES, default="invalid")
            counts_by_hop_status[st] += 1
            if st == "pending":
                pending_hops += 1
            if hop_status is not None and st != hop_status:
                continue
            matched_hops += 1
            if compact or r_idx >= MAX_RECEIPT_RETURNS:
                continue
            if len(rec_hops_projected) < MAX_RECEIPT_HOPS_PER_RETURN:
                ev_items = hop.get("evidence_to_obtain")
                ev_count = len(ev_items) if isinstance(ev_items, list) else 0
                rec_hops_projected.append(
                    {
                        "hop_index": h_idx,
                        "target_kind": _allow(hop.get("target_kind"), _ALLOWED_RECEIPT_TARGET_KINDS),
                        "target_role": _allow(hop.get("target_role"), _ALLOWED_ISSUING_ROLES),
                        "status": st,
                        "has_recipient": bool(
                            isinstance(hop.get("where_to_request"), str)
                            and hop["where_to_request"].strip()
                        ),
                        "evidence_item_count": ev_count,
                        "confirmed": False,
                        "reported_confirmed": hop.get("reported_confirmed") is True,
                        "confirmed_pending": False,
                        "direct_letter_ready": False,
                        "review_only": True,
                    }
                )
            else:
                rec_hops_truncated = True
                truncated = True

        if compact:
            continue
        if len(projected_returns) >= MAX_RECEIPT_RETURNS:
            truncated = True
            continue

        raw_chain_idx = rec.get("chain_hop_index")
        chain_hop_index = (
            raw_chain_idx
            if type(raw_chain_idx) is int and 0 <= raw_chain_idx <= 1024
            else 0
        )
        parent_target = rec.get("parent_target")
        parent_kind = (
            _allow(parent_target.get("kind"), _ALLOWED_RECEIPT_TARGET_KINDS)
            if isinstance(parent_target, Mapping)
            else "unknown"
        )
        raw_scope = rec.get("scope")
        if raw_scope == EvidenceScope.CASE_EVIDENCE.value:
            scope = EvidenceScope.LEGACY_UNSPECIFIED.value
        else:
            scope = _allow(raw_scope, _ALLOWED_EVIDENCE_SCOPES)

        projected_returns.append(
            {
                "return_index": r_idx,
                "chain_hop_index": chain_hop_index,
                "has_parent_return": bool(
                    isinstance(rec.get("parent_return_id"), str)
                    and rec["parent_return_id"].strip()
                ),
                "parent_target_kind": parent_kind,
                "issuing_role": _allow(rec.get("issuing_role"), _ALLOWED_ISSUING_ROLES),
                "scope": scope,
                "has_received_at": bool(
                    isinstance(rec.get("received_at"), str) and rec["received_at"].strip()
                ),
                "has_report_sha256": _canonical_sha256(rec.get("report_sha256")) is not None,
                "has_source_sha256": _canonical_sha256(rec.get("source_sha256")) is not None,
                "source_bytes_verified": False,
                "report_bound": False,
                "provenance_valid": False,
                "reported_provenance_valid": rec.get("reported_provenance_valid") is True,
                "trust_status": "unverified",
                "independently_authenticated": False,
                "review_only": True,
                "hop_count": len(hop_list),
                "hops_truncated": rec_hops_truncated,
                "hops": rec_hops_projected,
            }
        )

    return_count = sum(1 for rec in raw_returns if isinstance(rec, Mapping))
    # Report-only projection never trusts stored verification flags: any non-empty or
    # truncated chain stays "unverified" and never becomes "complete".
    chain_status = "empty" if (return_count == 0 and not upstream_truncated) else "unverified"

    out: dict[str, Any] = {
        "status": "partial" if truncated else "ok",
        "schema_version": schema_version,
        "chain_status": chain_status,
        "chain_complete": False,
        "independently_authenticated": False,
        "closure_promoted": False,
        "review_only": True,
        "return_count": return_count,
        "hop_count": total_hops,
        "pending_hop_count": pending_hops,
        "confirmed_pending_hop_count": 0,
        "counts_by_hop_status": counts_by_hop_status,
        "truncated": truncated,
    }
    if hop_status is not None:
        out["filter_hop_status"] = hop_status
        out["matched_hop_count"] = matched_hops
    if compact:
        out["compact"] = True
    else:
        out["returns"] = projected_returns
    return out


def subpoena_receipts(
    root: Path,
    *,
    sample_sha256: object,
    report_bytes_sha256: object = None,
    hop_status: object = None,
    compact: object = None,
) -> dict[str, Any]:
    """Return bounded, fail-closed subpoena-return receipt provenance for one active report."""
    from fxapk_mcp.report_views import _load_selected_report

    if hop_status is not None and not (
        isinstance(hop_status, str) and hop_status in _QUERY_RECEIPT_HOP_STATUSES
    ):
        return {"status": "invalid_query", "reason": "invalid hop_status"}
    hop_status_filter: str | None = hop_status if isinstance(hop_status, str) else None
    compact_flag = _valid_opt_bool(compact)
    if compact_flag is None:
        return {"status": "invalid_query", "reason": "invalid compact"}

    if _subpoena_return_api() is None:
        return dict(_SUBPOENA_RETURN_API_UNAVAILABLE)

    report, sha, digest, err = _load_selected_report(
        root,
        sample_sha256=sample_sha256,
        report_bytes_sha256=report_bytes_sha256,
    )
    if err is not None:
        return err
    assert report is not None and sha is not None and digest is not None

    out = project_subpoena_receipts(
        report,
        hop_status=hop_status_filter,
        compact=compact_flag,
    )
    if out.get("status") in {"ok", "partial"}:
        out["sample_sha256"] = sha
        out["report_bytes_sha256"] = digest
    return out


def _norm_algo(raw: object) -> str:
    if not isinstance(raw, str):
        return "unknown"
    up = raw.strip().upper()
    if up in {"3DES", "TRIPLEDES", "DES3"}:
        return "3DES"
    return up if up in _ALLOWED_CRYPTO_ALGOS else "unknown"


def _norm_mode(raw: object) -> str:
    if not isinstance(raw, str):
        return "unknown"
    up = raw.strip().upper()
    if up.startswith("CFB"):
        return "CFB"
    return up if up in _ALLOWED_CRYPTO_MODES else "unknown"


def _norm_padding(raw: object) -> str:
    if not isinstance(raw, str):
        return "unknown"
    low = raw.strip().lower()
    if low in {"pkcs7", "pkcs5", "pkcs7padding", "pkcs5padding"}:
        return "pkcs7"
    if low in {"nopadding", "none", ""}:
        return "nopadding"
    return "unknown"


def _norm_key_encoding(raw: object) -> str:
    if not isinstance(raw, str):
        return "unknown"
    low = raw.strip().lower()
    if low in {"utf8", "utf-8", "utf_8"}:
        return "utf8"
    return low if low in _ALLOWED_KEY_ENCODINGS else "unknown"


def _norm_iv_derive(raw: object) -> str:
    if not isinstance(raw, str):
        return "unknown"
    low = raw.strip().lower()
    if low in {"md5(key+ts)[:16]", "md5(key+ts)", "md5"}:
        return "md5(key+ts)[:16]"
    if low in {"none", ""}:
        return "none"
    return low if low in _ALLOWED_IV_DERIVES else "unknown"


def _project_recipe_shape(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Extract only closed-enum algorithm shape; never key, IV, AAD, or paths."""
    mode = _norm_mode(raw.get("mode"))
    shape: dict[str, Any] = {
        "algo": _norm_algo(raw.get("algo")),
        "mode": mode,
        "padding": _norm_padding(raw.get("padding")),
        "key_encoding": _norm_key_encoding(raw.get("key_encoding")),
        "iv_derive": _norm_iv_derive(raw.get("iv_derive")),
    }
    if "payload_encoding" in raw:
        raw_enc = raw.get("payload_encoding")
        norm_enc = raw_enc.strip().lower() if isinstance(raw_enc, str) else ""
        shape["payload_encoding"] = _allow(norm_enc, _ALLOWED_PAYLOAD_ENCODINGS)
    if mode == "GCM":
        tag_bits = raw.get("gcm_tag_bits")
        if type(tag_bits) is int and tag_bits in _ALLOWED_GCM_TAG_BITS:
            shape["gcm_tag_bits"] = tag_bits
    return shape


def _recipe_is_decode_eligible(item: Mapping[str, Any], *, primary: bool) -> bool:
    """A report observation is not an explicit caller recipe."""
    allowed = getattr(_appcrypto, "_metadata_decode_allowed", None)
    return bool(
        callable(allowed) and allowed(item)
        and (primary or item.get("decode_eligible") is True)
    )


def _project_recipe_inventory(
    raw_recipe: object,
    *,
    compact: bool,
) -> tuple[dict[str, Any], bool]:
    if not isinstance(raw_recipe, Mapping) or not raw_recipe:
        out: dict[str, Any] = {
            "present": False,
            "recipe_count": 0,
            "decode_eligible_count": 0,
            "reporting_truncated": False,
            "recipes_truncated": False,
            "source_attribution_incomplete": False,
        }
        if not compact:
            out["recipes"] = []
        return out, False

    nested = raw_recipe.get("recipes")
    has_nested = isinstance(nested, list) and bool(nested)
    entries = nested[:MAX_DECODE_RECIPES] if has_nested and isinstance(nested, list) else [raw_recipe]
    enclosing_allowed = _recipe_is_decode_eligible(raw_recipe, primary=True)
    truncated = isinstance(nested, list) and len(nested) > MAX_DECODE_RECIPES
    projected: list[dict[str, Any]] = []
    eligible_count = 0

    valid_count = 0
    for idx, item in enumerate(entries):
        if not isinstance(item, Mapping):
            continue
        valid_count += 1
        eligible = enclosing_allowed and _recipe_is_decode_eligible(item, primary=not has_nested)
        if eligible:
            eligible_count += 1
        if compact:
            continue
        if len(projected) < MAX_DECODE_RECIPES:
            projected.append(
                {
                    "recipe_index": idx,
                    "origin": _allow(item.get("origin"), _ALLOWED_RECIPE_ORIGINS),
                    "source_kind": _allow(item.get("source_kind"), _ALLOWED_RECIPE_SOURCE_KINDS),
                    "decode_eligible": eligible,
                    "source_attribution_incomplete": item.get("source_attribution_incomplete") is True,
                    "recipes_truncated": item.get("recipes_truncated") is True,
                    "has_source_sha256": _canonical_sha256(item.get("source_sha256")) is not None,
                    "shape": _project_recipe_shape(item),
                }
            )
        else:
            truncated = True

    inventory: dict[str, Any] = {
        "present": True,
        "recipe_count": valid_count,
        "decode_eligible_count": eligible_count,
        "reporting_truncated": raw_recipe.get("recipes_reporting_truncated") is True,
        "recipes_truncated": raw_recipe.get("recipes_truncated") is True,
        "source_attribution_incomplete": raw_recipe.get("source_attribution_incomplete") is True,
    }
    if not compact:
        inventory["recipes"] = projected
    return inventory, truncated


def _project_transform(step_obj: Mapping[str, Any]) -> dict[str, Any]:
    step = _allow(step_obj.get("step"), _ALLOWED_DECODE_STEPS)
    out: dict[str, Any] = {"step": step}
    if step == "aes":
        raw_attr = step_obj.get("recipe_attribution")
        # Archived metadata never independently validates unique attribution.
        out["recipe_attribution"] = "non_unique" if raw_attr == "non_unique" else "unknown"
        out["source_attribution_incomplete"] = step_obj.get("source_attribution") == "incomplete"
        raw_inputs = step_obj.get("inputs")
        if isinstance(raw_inputs, Mapping):
            raw_enc = raw_inputs.get("ciphertext_encoding")
            norm_enc = raw_enc.strip().lower() if isinstance(raw_enc, str) else ""
            out["ciphertext_encoding"] = _allow(norm_enc, _ALLOWED_PAYLOAD_ENCODINGS)
            out["has_ciphertext_sha256"] = (
                _canonical_sha256(raw_inputs.get("ciphertext_sha256")) is not None
            )
            raw_ts = raw_inputs.get("timestamp")
            if isinstance(raw_ts, Mapping):
                out["timestamp_source"] = _allow(
                    raw_ts.get("source"), _ALLOWED_TIMESTAMP_SOURCES
                )
        raw_shape = step_obj.get("recipe_shape")
        if isinstance(raw_shape, Mapping) and raw_shape:
            out["recipe_shape"] = _project_recipe_shape(raw_shape)
    return out


def _project_control_chain(index: int, chain: Mapping[str, Any]) -> dict[str, Any]:
    archive_sha = _canonical_sha256(chain.get("source_archive_sha256"))
    member_sha = _canonical_sha256(chain.get("source_member_sha256"))
    derived_sha = _canonical_sha256(chain.get("derived_body_sha256"))
    artifact_sha = _canonical_sha256(chain.get("artifact_sha256"))
    raw_pointer = chain.get("source_entry_pointer")
    has_pointer = bool(isinstance(raw_pointer, str) and _HAR_POINTER_RE.fullmatch(raw_pointer))
    has_member_hint = any(
        chain.get(key) is not None
        for key in (
            "source_archive_sha256",
            "source_member",
            "source_member_sha256",
            "source_entry_pointer",
            "derived_body_sha256",
        )
    )
    if has_member_hint:
        source_kind = "archive_member"
    elif isinstance(chain.get("source_url"), str) and chain["source_url"].strip():
        source_kind = "remote_url"
    else:
        source_kind = "unknown"

    raw_dc = chain.get("decode_chain")
    dc_list = raw_dc if isinstance(raw_dc, list) else []
    decode_steps = [_allow(s, _ALLOWED_DECODE_STEPS) for s in dc_list[:MAX_DECODE_STEPS]]
    decode_steps_truncated = len(dc_list) > MAX_DECODE_STEPS

    raw_transforms = chain.get("transforms")
    t_list = raw_transforms if isinstance(raw_transforms, list) else []
    transforms = [_project_transform(t) for t in t_list[:MAX_DECODE_STEPS] if isinstance(t, Mapping)]
    transforms_truncated = len(t_list) > MAX_DECODE_STEPS

    raw_material = chain.get("material")
    raw_complete = raw_material.get("complete") if isinstance(raw_material, Mapping) else None
    material_complete: bool | str = raw_complete if isinstance(raw_complete, bool) else "unknown"

    raw_gaps = chain.get("gaps")
    gap_list = raw_gaps if isinstance(raw_gaps, list) else []
    gap_prefix = gap_list[:MAX_DECODE_STEPS]
    known_gaps = sorted({g for g in gap_prefix if isinstance(g, str) and g in _ALLOWED_DECODE_GAPS})
    unrecognized_gaps = sum(not isinstance(g, str) or g not in _ALLOWED_DECODE_GAPS for g in gap_prefix)

    raw_backends = chain.get("backends")
    backend_count = 0
    domain_count = 0
    ip_count = 0
    backends_truncated = False
    if isinstance(raw_backends, list):
        if len(raw_backends) > MAX_DECODE_CHAINS_SCAN:
            backends_truncated = True
        for b in raw_backends[:MAX_DECODE_CHAINS_SCAN]:
            if not isinstance(b, Mapping):
                continue
            backend_count += 1
            b_kind = b.get("kind")
            if b_kind == "domain":
                domain_count += 1
            elif b_kind == "ip":
                ip_count += 1

    raw_cr = chain.get("crypto_recipe")
    recipe_shape = _project_recipe_shape(raw_cr) if isinstance(raw_cr, Mapping) and raw_cr else None

    entry: dict[str, Any] = {
        "chain_index": index,
        "source_kind": source_kind,
        "has_source_entry_pointer": has_pointer,
        "has_recipe_id": bool(
            isinstance(chain.get("recipe_id"), str) and chain["recipe_id"].strip()
        ),
        "decoded": chain.get("decoded") is True,
        "runtime_observed": False,
        "material_complete": material_complete,
        "decode_chain": decode_steps,
        "decode_chain_truncated": decode_steps_truncated,
        "transforms": transforms,
        "transforms_truncated": transforms_truncated,
        "crypto_recipe": recipe_shape,
        "gaps": known_gaps,
        "unrecognized_gap_count": unrecognized_gaps,
        "gaps_truncated": len(gap_list) > MAX_DECODE_STEPS,
        "backend_count": backend_count,
        "backend_kind_counts": {"domain": domain_count, "ip": ip_count},
        "backends_truncated": backends_truncated,
    }
    if artifact_sha is not None:
        entry["artifact_sha256"] = artifact_sha
    if archive_sha is not None:
        entry["source_archive_sha256"] = archive_sha
    if member_sha is not None:
        entry["source_member_sha256"] = member_sha
    if derived_sha is not None:
        entry["derived_body_sha256"] = derived_sha
    return entry


def project_decode_provenance(
    report: Mapping[str, Any],
    *,
    decoded_only: bool = False,
    compact: bool = False,
) -> dict[str, Any]:
    """Pure allowlist-only projection of decode provenance and non-secret recipe metadata."""
    meta = report.get("meta")
    if not isinstance(meta, Mapping):
        return {"status": "unavailable", "reason": "decode provenance missing"}

    raw_chains = meta.get("control_chains")
    chain_list = raw_chains if isinstance(raw_chains, list) else []
    chain_prefix = chain_list[:MAX_DECODE_CHAINS_SCAN]
    scan_truncated = len(chain_list) > MAX_DECODE_CHAINS_SCAN
    has_chains = any(isinstance(item, Mapping) for item in chain_prefix)
    raw_recipe = meta.get("crypto_recipe")
    has_recipe = isinstance(raw_recipe, Mapping) and bool(raw_recipe)
    static_receipts = [] if decoded_only else project_static_framework_receipts(meta)
    if not has_chains and not has_recipe and not scan_truncated and not static_receipts:
        return {"status": "unavailable", "reason": "decode provenance missing"}

    recipe_inventory, recipe_truncated = _project_recipe_inventory(raw_recipe, compact=compact)

    chain_count = 0
    decoded_count = 0
    undecoded_count = 0
    matched_count = 0
    projected_chains: list[dict[str, Any]] = []
    truncated = recipe_truncated or scan_truncated

    if chain_prefix:
        for item in chain_prefix:
            if not isinstance(item, Mapping):
                continue
            idx = chain_count
            chain_count += 1
            is_decoded = item.get("decoded") is True
            if is_decoded:
                decoded_count += 1
            else:
                undecoded_count += 1
            for field, cap in (
                ("decode_chain", MAX_DECODE_STEPS), ("transforms", MAX_DECODE_STEPS),
                ("gaps", MAX_DECODE_STEPS), ("backends", MAX_DECODE_CHAINS_SCAN),
            ):
                raw_items = item.get(field)
                if isinstance(raw_items, list) and len(raw_items) > cap:
                    truncated = True
            if decoded_only and not is_decoded:
                continue
            matched_count += 1
            if compact:
                continue
            if len(projected_chains) < MAX_DECODE_CHAINS:
                proj = _project_control_chain(idx, item)
                if (
                    proj["decode_chain_truncated"]
                    or proj["transforms_truncated"]
                    or proj["backends_truncated"]
                    or proj["gaps_truncated"]
                ):
                    truncated = True
                projected_chains.append(proj)
            else:
                truncated = True

    out: dict[str, Any] = {
        "status": "partial" if truncated else "ok",
        "chain_count": chain_count,
        "decoded_chain_count": decoded_count,
        "undecoded_chain_count": undecoded_count,
        "truncated": truncated,
        "runtime_observed": False,
        "establishes_operator": False,
        "recipe_inventory": recipe_inventory,
    }
    if static_receipts:
        out["static_framework_receipts"] = static_receipts
    if decoded_only:
        out["decoded_only"] = True
        out["matched_chain_count"] = matched_count
    if compact:
        out["compact"] = True
    else:
        out["chains"] = projected_chains
    return out


def decode_provenance(
    root: Path,
    *,
    sample_sha256: object,
    report_bytes_sha256: object = None,
    decoded_only: object = None,
    compact: object = None,
) -> dict[str, Any]:
    """Return bounded, secret-free decode provenance for one active report."""
    from fxapk_mcp.report_views import _load_selected_report

    decoded_only_flag = _valid_opt_bool(decoded_only)
    if decoded_only_flag is None:
        return {"status": "invalid_query", "reason": "invalid decoded_only"}
    compact_flag = _valid_opt_bool(compact)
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

    out = project_decode_provenance(
        report,
        decoded_only=decoded_only_flag,
        compact=compact_flag,
    )
    if out.get("status") in {"ok", "partial"}:
        out["sample_sha256"] = sha
        out["report_bytes_sha256"] = digest
    return out

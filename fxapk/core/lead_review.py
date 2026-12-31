from __future__ import annotations

from collections import Counter
from typing import Any

from fxapk.core.admission import evaluate_evidence
from fxapk.core.evidence_scope import _network_key, project_serialized_lead
from fxapk.core.integrity import evidence_id, sha256_canonical_json as digest
from fxapk.core.method_links import mapping, method_context, receipt_status, rows
from fxapk.core.models import ADVICE_INVESTIGATE
from fxapk.core.upload_config.presentation import filter_serialized_upload_report, project_upload

Row = dict[str, Any]
MAX_REFS = 128
MAX_LEADS = 4096


def _source(ref: Row, state: str, package: str, collection: str, parent: str) -> Row:
    scope = str(ref.get("scope") or "legacy_unspecified")
    origin = mapping(ref.get("provenance"))
    location = str(ref.get("location") or "")
    source = str(ref.get("source") or "")
    eid = evidence_id(source, location)
    group = origin.get("artifact_sha256") or origin.get("member_sha256") or eid
    consistent = ref.get("evidence_id", eid) == eid
    candidate = None
    if package and parent and consistent:
        from fxapk.core.phase2.inventory import candidate_id

        candidate = candidate_id(package, collection, parent, eid, scope)
    return {
        "source": source, "location": location, "scope": scope, "state": state, "evidence_id": eid,
        "collection": collection, "identity_consistent": consistent,
        "candidate_id": candidate,
        "group": digest(group), "locator": mapping(ref.get("locator")),
    }


def _target(row: Row, endpoint: Row) -> bool:
    return bool(
        str(row.get("value") or "").startswith("JSBridge:")
        or row.get("category") == "REMOTE_CONFIG"
        or mapping(endpoint.get("enrichment")).get("config_runtime_bindings")
        or any(r.get("source") == "static-dex-xref" for r in rows(row.get("source_refs")))
    )


def _identity(lead: Row, endpoint: Row) -> tuple[bool, str]:
    from fxapk.core.provider_review import assess_evidenced_actionability

    if not endpoint:
        return False, "insufficient_evidence"
    enrichment = mapping(endpoint.get("enrichment"))
    decision = assess_evidenced_actionability(
        {**endpoint, "where_to_request": lead.get("where_to_request")},
        attribution=mapping(enrichment.get("attribution")), enrichment=enrichment,
    )
    return decision.get("operator_identity_asserted") is True, str(decision["actionability"])


def _item(report: Row, raw: Row, endpoint: Row, related: list[Row], package: str, context: Any) -> Row:
    from fxapk.report.letters import _is_actionable

    meta = mapping(report.get("meta"))
    value = str(raw.get("value") or "")
    category = str(raw.get("category") or "")
    sample = meta.get("sample_sha256")
    relevant = {"meta": meta, "endpoints": related}
    projected = project_serialized_lead(relevant, raw)
    effective = rows(projected.get("source_refs"))
    refs = rows(raw.get("source_refs"))
    known: set[str] = set()
    admitted: set[str] = set()
    combined: list[tuple[str, Row]] = []
    for ref in refs:
        token = digest(ref, allow_nan=True)
        known.add(token)
        if len(combined) < MAX_REFS:
            combined.append((token, ref))
    source_count = len(refs)
    for ref in effective:
        token = digest(ref, allow_nan=True)
        admitted.add(token)
        if token not in known:
            source_count += 1
            if len(combined) < MAX_REFS:
                combined.append((token, ref))
    parent = ""
    owners = {}
    if package:
        from fxapk.core.phase2.inventory import _stable_parent_id

        identity = _stable_parent_id("leads", raw)
        parent = identity[0] if identity else ""
        if source_count > len(refs):
            for target in related:
                owner = _stable_parent_id("endpoints", target)
                if owner:
                    for ref in rows(target.get("evidences")):
                        owners[digest(ref, allow_nan=True)] = owner[0]
    sources: list[Row] = []
    methods: list[Row] = []
    gaps: set[str] = set()
    eligible: list[Row] = []
    if not sample:
        gaps.add("sample_missing")
    if source_count > MAX_REFS:
        gaps.add("reference_limit")
    for token, ref in combined:
        active = token in admitted
        state = receipt_status(report, value, ref)
        if state in ("receipt_mismatch", "unverified_receipt"):
            gaps.add(state)
        if state == "exact" and evaluate_evidence(ref, "dex_query").state == "allowed":
            origin = mapping(ref.get("provenance"))
            detail = mapping(ref.get("locator"))
            methods.append({
                "kind": "exact", "method": detail.get("method_descriptor"), "location": ref.get("location"),
                "dex": {k: origin.get(k) for k in ("member_path", "member_ordinal", "member_sha256")},
                "receipt": origin.get("receipt_id"), "binding": origin.get("method_binding"),
                "offset": detail.get("instruction_offset"), "unit": detail.get("offset_unit"),
            })
        elif state == "exact":
            state = "reference_only"
        if active:
            eligible.append(ref)
        owner_kind, owner_id = ("leads", parent) if token in known else ("endpoints", owners.get(token, ""))
        source = _source(ref, state or ("admitted" if active else "reference_only"), package, owner_kind, owner_id)
        if not source["identity_consistent"]:
            gaps.add("evidence_id_mismatch")
        sources.append(source)
    if not effective:
        gaps.add("no_admitted_source")
    if any(s["scope"] != "case_evidence" for s in sources):
        gaps.add("reference_only")
    indexed, issues = method_context(meta, value)
    if effective:
        methods.extend(indexed)
    gaps.update(g for g in issues if g != "no_index_link" or not methods)
    methods = list({digest(r): r for r in methods}.values())
    exact = any(r["kind"] == "exact" for r in methods)
    static = any(not str(r.get("source", "")).startswith("runtime") and r.get("source") != "static-dex-xref"
                 for r in eligible)
    subject_verified, readiness = _identity(projected, endpoint) if effective else (False, "insufficient_evidence")
    draft = _is_actionable(projected)
    facts, events, conflicts = context.resolve(value, endpoint, eligible, gaps)
    claims = {
        "declaration": bool(static), "reference": "exact" if exact else "method_context" if methods else "missing",
        **facts, "advice": projected.get("advice") == ADVICE_INVESTIGATE,
        "draft_eligible": draft, "operator_verified": subject_verified,
    }
    if not methods:
        gaps.add("method_missing")
    if not draft and claims["advice"]:
        gaps.add("recipient_or_request_missing")
    if not subject_verified:
        gaps.add("operator_unverified")
    return {
        "id": digest([sample, category, value]), "category": category, "value": value,
        "subject": projected.get("subject"), "recipient": projected.get("where_to_request"),
        "role": projected.get("recipient_role") or projected.get("role") or projected.get("subject_role"),
        "requests": projected.get("evidence_to_obtain") if isinstance(projected.get("evidence_to_obtain"), list) else [],
        "advice": projected.get("advice"), "readiness": readiness, "claims": claims,
        "sources": sources, "source_groups": len({s["group"] for s in sources if s["state"] in ("admitted", "exact")}),
        "methods": methods, "observations": events, "conflicts": sorted(conflicts), "gaps": sorted(gaps),
        "source_count": source_count, "sources_omitted": source_count - len(combined),
        "shape_uncertain": bool(raw.get("shape_uncertain")), "sni_masquerade": bool(raw.get("sni_masquerade")),
    }


def review_leads(report: Row, *, package_id: str = "", all_leads: bool = False) -> Row:
    from fxapk.core.runtime_links import RuntimeReview

    meta = mapping(report.get("meta"))
    view = filter_serialized_upload_report(report, project_upload(meta))
    endpoints: dict[tuple[str, str], list[Row]] = {}
    related: dict[tuple[str, str], list[Row]] = {}
    for ep in rows(view.get("endpoints")):
        key = str(ep.get("kind", "")).upper(), str(ep.get("value", ""))
        endpoints.setdefault(key, []).append(ep)
        if normalized := _network_key(*key):
            related.setdefault(normalized, []).append(ep)
    context = RuntimeReview(view)
    result: list[Row] = []
    omitted = 0
    for raw in rows(view.get("leads")):
        category, value = raw.get("category"), raw.get("value")
        if not isinstance(category, str) or not isinstance(value, str):
            continue
        matches = endpoints.get((category.upper(), value), [])
        endpoint = matches[0] if len(matches) == 1 else {}
        if not (all_leads or _target(raw, endpoint) or context.contains(value)):
            continue
        if len(result) >= MAX_LEADS:
            omitted += 1
            continue
        normalized = _network_key(category, value)
        item = _item(view, raw, endpoint, related.get(normalized, []) if normalized else [], package_id, context)
        if all_leads and type(raw.get("_review_order")) is int:
            item["_review_order"] = raw["_review_order"]
        if len(matches) > 1:
            item["conflicts"].append("ambiguous_endpoint")
        result.append(item)
    return {"schema": "lead-review/1", "items": result, "omitted": omitted,
            "quality": context.quality, "counts": dict(Counter(r["claims"]["reference"] for r in result))}


def compact(item: Row) -> Row:
    return {key: item[key] for key in ("id", "claims", "source_groups", "source_count", "sources_omitted")}


def summary(review: Row) -> Row:
    return {**{k: review[k] for k in ("schema", "counts", "quality")},
            "items": [compact(r) for r in review["items"][:64]],
            "omitted": review["omitted"] + max(0, len(review["items"]) - 64)}


def refresh_summary(report: Row) -> None:
    meta = report.get("meta")
    if not isinstance(meta, dict):
        return
    review = review_leads(report)
    updated = dict(meta)
    updated.pop("lead_review", None)
    if review["items"]:
        updated["lead_review"] = summary(review)
    report["meta"] = updated

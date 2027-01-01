from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from fxapk.core.admission import evaluate_evidence
from fxapk.core.evidence_scope import _network_key, lead_evidence_context, project_serialized_lead
from fxapk.core.integrity import evidence_id, sha256_canonical_json as digest
from fxapk.core.method_links import mapping, method_context, receipt_status, rows
from fxapk.core.models import ADVICE_INVESTIGATE, ADVICE_SKIP
from fxapk.core.observations import instance_anchors, instance_ref
from fxapk.core.upload_config.presentation import filter_serialized_upload_report, project_upload

if TYPE_CHECKING:
    from fxapk.core.runtime_links import BusinessWindow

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


def _references(raw: Row, effective: list[Row], related: list[Row], package: str) -> Iterator[tuple[Row, bool, str, str]]:
    refs = rows(raw.get("source_refs"))
    admitted = {digest(ref, allow_nan=True): ref for ref in effective}
    known: set[str] = set()
    parent = ""
    if package:
        from fxapk.core.phase2.inventory import _stable_parent_id

        identity = _stable_parent_id("leads", raw)
        parent = identity[0] if identity else ""
    for ref in refs:
        token = digest(ref, allow_nan=True)
        known.add(token)
        yield ref, token in admitted, "leads", parent
    if admitted.keys() <= known:
        return
    owners = {}
    if package and len(refs) < MAX_REFS:
        for target in related:
            owner = _stable_parent_id("endpoints", target)
            if owner:
                for ref in rows(target.get("evidences")):
                    owners[digest(ref, allow_nan=True)] = owner[0]
    for token, ref in admitted.items():
        if token not in known:
            yield ref, True, "endpoints", owners.get(token, "")


def _project(report: Row, raw: Row, related: list[Row]) -> Row:
    return project_serialized_lead({"meta": mapping(report.get("meta")), "endpoints": related}, raw)


def _item(report: Row, raw: Row, endpoint: Row, related: list[Row], package: str, context: Any,
          match_evidence_id: str | None, windows: list[BusinessWindow] | None) -> Row | None:
    from fxapk.report.letters import _is_actionable

    meta = mapping(report.get("meta"))
    value = str(raw.get("value") or "")
    category = str(raw.get("category") or "")
    sample = meta.get("sample_sha256")
    projected = _project(report, raw, related)
    effective = rows(projected.get("source_refs"))
    sources: list[Row] = []
    source_count = 0
    groups: set[str] = set()
    matched = match_evidence_id is None
    methods_by_key: dict[str, Row] = {}
    gaps: set[str] = set()
    if not sample:
        gaps.add("sample_missing")
    for ref, active, owner_kind, owner_id in _references(raw, effective, related, package):
        source_count += 1
        state = receipt_status(report, value, ref)
        if state in ("receipt_mismatch", "unverified_receipt"):
            gaps.add(state)
        if state == "exact" and evaluate_evidence(ref, "dex_query").state == "allowed":
            origin = mapping(ref.get("provenance"))
            detail = mapping(ref.get("locator"))
            method = {
                "kind": "exact", "method": detail.get("method_descriptor"), "location": ref.get("location"),
                "dex": {k: origin.get(k) for k in ("member_path", "member_ordinal", "member_sha256")},
                "receipt": origin.get("receipt_id"), "binding": origin.get("method_binding"),
                "offset": detail.get("instruction_offset"), "unit": detail.get("offset_unit"),
            }
            key = digest(method)
            if len(methods_by_key) < MAX_REFS:
                methods_by_key[key] = method
            elif key not in methods_by_key:
                gaps.add("method_limit")
        elif state == "exact":
            state = "reference_only"
        visible = source_count <= MAX_REFS
        source = _source(ref, state or ("admitted" if active else "reference_only"),
                         package if visible else "", owner_kind, owner_id)
        if source["evidence_id"] == match_evidence_id:
            matched = True
        if not source["identity_consistent"]:
            gaps.add("evidence_id_mismatch")
        if source["scope"] != "case_evidence":
            gaps.add("reference_only")
        if source["state"] in ("admitted", "exact"):
            groups.add(source["group"])
        if visible:
            sources.append(source)
    if not matched:
        return None
    if source_count > MAX_REFS:
        gaps.add("reference_limit")
    if not effective:
        gaps.add("no_admitted_source")
    indexed, issues = method_context(meta, value)
    if effective:
        methods_by_key.update((digest(r), r) for r in indexed)
    methods = list(methods_by_key.values())
    gaps.update(g for g in issues if g != "no_index_link" or not methods)
    exact = any(r["kind"] == "exact" for r in methods)
    static = any(not str(r.get("source", "")).startswith("runtime") and r.get("source") != "static-dex-xref"
                 for r in effective)
    subject_verified, readiness = _identity(projected, endpoint) if effective else (False, "insufficient_evidence")
    draft = _is_actionable(projected)
    facts, events, conflicts = context.resolve(value, endpoint, effective, gaps, windows=windows)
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
        "sources": sources, "source_groups": len(groups),
        "methods": methods, "observations": events, "conflicts": sorted(conflicts), "gaps": sorted(gaps),
        "source_count": source_count, "sources_omitted": source_count - len(sources),
        "shape_uncertain": bool(raw.get("shape_uncertain")), "sni_masquerade": bool(raw.get("sni_masquerade")),
    }


class ReviewIndex:
    def __init__(self, view: Row) -> None:
        from fxapk.core.runtime_links import RuntimeReview

        self.view = view
        self.context = RuntimeReview(view)
        self.anchors = instance_anchors(rows(view.get("leads")))
        self.endpoints: dict[tuple[str, str], list[Row]] = {}
        self.related: dict[tuple[str, str], list[Row]] = {}
        for ep in rows(lead_evidence_context(view)["endpoints"]):
            key = str(ep.get("kind", "")).upper(), str(ep.get("value", ""))
            self.endpoints.setdefault(key, []).append(ep)
            if normalized := _network_key(*key):
                self.related.setdefault(normalized, []).append(ep)

    def _matches(self, raw: Row) -> list[Row]:
        return self.endpoints.get((raw["category"].upper(), raw["value"]), [])

    def selected(self, raw: Row) -> bool:
        if not isinstance(raw.get("category"), str) or not isinstance(raw.get("value"), str):
            return False
        if id(raw) in self.anchors:
            return True
        matches = self._matches(raw)
        return _target(raw, matches[0] if len(matches) == 1 else {}) or self.context.contains(raw["value"])

    def instance(self, raw: Row) -> str | None:
        anchors = self.anchors.get(id(raw))
        if not anchors:
            return None
        return instance_ref(self.context.sample, raw["category"], raw["value"], anchors)

    def _related(self, raw: Row) -> list[Row]:
        normalized = _network_key(raw["category"], raw["value"])
        return self.related.get(normalized, []) if normalized else []

    def priority(self, raw: Row) -> tuple[bool, bool, bool]:
        from fxapk.report.letters import _is_actionable

        projected = _project(self.view, raw, self._related(raw))
        advice = projected.get("advice")
        return _is_actionable(projected), advice == ADVICE_INVESTIGATE, advice == ADVICE_SKIP

    def item(self, raw: Row, package_id: str = "", match_evidence_id: str | None = None,
             *, windows: list[BusinessWindow] | None = None) -> Row | None:
        matches = self._matches(raw)
        endpoint = matches[0] if len(matches) == 1 else {}
        item = _item(self.view, raw, endpoint, self._related(raw), package_id, self.context, match_evidence_id, windows)
        if item is not None and id(raw) in self.anchors:
            item["object_id"] = item["id"]
            if ref := self.instance(raw):
                item["id"] = ref
            else:
                item["conflicts"].append("ambiguous_identity")
                item["ambiguous_identity"] = True
        if item is not None and len(matches) > 1:
            item["conflicts"].append("ambiguous_endpoint")
        return item


def review_leads(report: Row, *, package_id: str = "", all_leads: bool = False,
                 match_evidence_id: str | None = None, batch: int = 1,
                 priorities: dict[int, int] | None = None) -> Row:
    if batch < 1:
        raise ValueError("invalid_review_batch")
    meta = mapping(report.get("meta"))
    view = filter_serialized_upload_report(report, project_upload(meta))
    index = ReviewIndex(view)
    result: list[Row] = []
    candidates: list[tuple[int, Row]] = []
    for position, raw in enumerate(rows(view.get("leads")), 1):
        category, value = raw.get("category"), raw.get("value")
        if not isinstance(category, str) or not isinstance(value, str):
            continue
        if not all_leads and not index.selected(raw):
            continue
        if priorities is not None and raw["_review_order"] not in priorities:
            continue
        candidates.append((position, raw))
    total = len(candidates)
    eligible = None
    if all_leads and total > MAX_LEADS:
        ranks = {pos: index.priority(raw) for pos, raw in candidates}
        eligible = sum(rank[0] for rank in ranks.values())

        def order(pair: tuple[int, Row]) -> tuple[bool, int, bool, bool, str, str, int]:
            pos, raw = pair
            group = priorities[raw["_review_order"]] if priorities is not None else 0
            draft, investigate, skipped = ranks[pos]
            return not draft, group, not investigate, skipped, raw["category"], raw["value"], pos

        candidates.sort(key=order)
    start = (batch - 1) * MAX_LEADS
    selected = candidates[start:start + MAX_LEADS]
    for position, raw in selected:
        item = index.item(raw, package_id, match_evidence_id)
        if item is None:
            continue
        if all_leads:
            item["position"] = position
        if priorities is not None:
            item["_review_order"] = raw["_review_order"]
        result.append(item)
    review: Row = {"schema": "lead-review/1", "items": result, "omitted": total - len(selected),
                   "quality": index.context.quality, "counts": dict(Counter(r["claims"]["reference"] for r in result))}
    if all_leads:
        in_batch = sum(r["claims"]["draft_eligible"] for r in result)
        review["coverage"] = {
            "batch": batch, "batches": max(1, (total + MAX_LEADS - 1) // MAX_LEADS), "limit": MAX_LEADS,
            "total": total, "in_batch": len(result),
            "draft_eligible": in_batch if eligible is None else eligible, "draft_eligible_in_batch": in_batch,
        }
    return review


def compact(item: Row) -> Row:
    fields = ("id", "claims", "source_groups", "source_count", "sources_omitted", "object_id", "ambiguous_identity")
    return {key: item[key] for key in fields if key in item}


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

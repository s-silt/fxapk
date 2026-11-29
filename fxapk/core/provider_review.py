"""Offline provider-role review plans, never provider identity verification.

This projection consumes the existing closure evidence layers. It does not
query a provider, modify a report, infer a service operator, or turn two API
views from the same data family into independent corroboration. Its output is
an intermediate review worklist, not a formal report or a closure verdict.
"""
from __future__ import annotations

import functools
import re

from collections.abc import Mapping, Sequence
from typing import Any

from fxapk.core import tld_policy
from fxapk.core.source_status import normalize_source_status_map
from fxapk.core.source_catalog import source_access_summary

SCHEMA_VERSION = "provider-review-plan/1.0"
MAX_TARGETS = 200
#: Recipient/clue text longer than this is not keyword-interpreted at all.
MAX_HINT_CHARS = 512
ROLES = ("resource_holder", "origin_network", "hosting_provider", "edge_provider",
         "service_operator")
SOURCE_FAMILIES = {
    "fofa": "fofa", "fofa_profile": "fofa", "fofa_host": "fofa",
    "shodan": "shodan", "internetdb": "shodan",
    "daydaymap": "daydaymap", "daydaymap_profile": "daydaymap",
    "rdap": "registration", "whois": "registration", "ip_rdap": "registration",
    "ripestat_bgp": "ripe_ris", "cymru": "cymru", "asn": "ip_api",
    "dns": "dns", "dns_records": "dns", "certs": "certificate_transparency",
    "censys": "censys", "quake": "quake", "hunter": "hunter", "zoomeye": "zoomeye",
    "icp": "icp_registration", "urlscan": "urlscan", "otx": "otx",
    "virustotal": "virustotal",
}
# Target support of the current CLI adapters, not broader provider product features.
_IP_ONLY_WORKLIST_PROVIDERS = frozenset({
    "ip_rdap", "cymru", "asn", "ripestat_bgp", "internetdb", "censys",
})
# These are candidate evidence sources, not interchangeable identity authorities.
_ROLE_SOURCES = {
    "resource_holder": ("ip_rdap",),
    "origin_network": ("ripestat_bgp", "cymru", "asn"),
    "hosting_provider": ("ip_rdap", "ripestat_bgp", "censys", "shodan", "quake"),
    "edge_provider": ("dns_records", "dns", "certs", "censys", "shodan"),
    "service_operator": (),  # Requires reviewed first-party/account-level evidence.
}
_ROLE_LAYER = {"resource_holder": "resource_registration", "origin_network": "bgp_announcement",
               "hosting_provider": "hosting_delivery"}
_ENTITY_FIELDS = {"resource_holder": ("org", "netname"),
                  "origin_network": ("asn_holder",), "hosting_provider": ("provider",)}


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def source_family(provider: str) -> str:
    """Unknown adapters never earn a claim of source independence."""
    return SOURCE_FAMILIES.get(provider, "unclassified")


def _entity_names(evidence: Mapping[str, Any], fields: tuple[str, ...]) -> list[str]:
    def first_name(item: Mapping[str, Any]) -> str | None:
        for field in fields:
            value = item.get(field)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return None

    name = first_name(evidence)
    names = {name} if name else set()
    # A network label and an organization are not two competing entities.
    # Prefer the first available field within each scoped record.
    per_ip = evidence.get("per_ip")
    if isinstance(per_ip, Mapping):
        for item in per_ip.values():
            if isinstance(item, Mapping):
                name = first_name(item)
                if name:
                    names.add(name)

    return sorted(names)


def _source_action(status: Mapping[str, Any]) -> str:
    state = status.get("status")
    if state == "hit":
        return "review_existing_evidence_and_observation_time"
    if state == "no_record":
        return "retain_negative_lookup_seek_independent_evidence"
    if state == "disabled":
        return "confirm_credentials_and_product_scope_before_query"
    if state == "failed":
        error = status.get("error_type")
        if isinstance(error, str) and error in {"auth_failed", "authentication_failed", "permission_denied", "quota_insufficient", "rate_limited",
                     "http_401", "http_403", "http_429", "local_rate_limit"}:
            return "resolve_access_or_quota_do_not_retry_automatically"
        return "diagnose_failure_before_bounded_retry"
    if state == "skipped":
        return "review_skip_reason_and_query_budget"
    return "plan_authorized_lookup_with_budget"


def _role_review(role: str, target: Mapping[str, Any], sources: Mapping[str, Any],
                 raw: bool) -> dict[str, Any]:
    layer = _mapping(_mapping(target.get("layers")).get(_ROLE_LAYER.get(role, "")))
    evidence = _mapping(layer.get("evidence"))
    names = _entity_names(evidence, _ENTITY_FIELDS.get(role, ()))
    observed_status = layer.get("status")
    if role == "edge_provider":
        origin = _mapping(target.get("origin"))
        name = origin.get("edge_provider")
        names = [name.strip()] if isinstance(name, str) and name.strip() else []
        if not names and target.get("kind") == "domain" and isinstance(target.get("value"), str):
            # Local suffix rule only: a product-role label, never origin/operator/tenant.
            match = tld_policy.provider_suffix_label(target["value"])
            if match is not None and match.role in {"cdn", "waf"}:
                names = [match.provider]
        observed_status = "partial" if names else "unknown"
    if role == "service_operator":
        # Infrastructure/closure completeness is never operator identity proof.
        names = []
        observed_status = "unknown"
    state = ("multiple_scoped_candidates" if len(names) > 1 else
             "candidate_requires_review" if names else "unresolved")
    available = [(provider, _mapping(sources[provider]))
                 for provider in _ROLE_SOURCES[role] if provider in sources]
    gaps = []
    if not names:
        gaps.append("entity_not_established")
    if observed_status != "complete":
        gaps.append("role_evidence_incomplete")
    if len(names) > 1:
        gaps.append("preserve_per_ip_entity_scope_do_not_majority_vote")
    # Collection time and TTL do not prove when a service was observed.
    gaps.append("observation_time_and_case_time_alignment_require_review")
    if role == "service_operator":
        actions = [{"action": "obtain_authorized_first_party_operator_evidence",
                    "automatic_query": False}]
        gaps.append("asn_icp_shared_ip_and_family_links_are_not_operator_proof")
    elif available:
        actions = [{"provider": provider, "source_family": source_family(provider),
                    "status": status.get("status"), "action": _source_action(status),
                    "automatic_query": False} for provider, status in available]
    else:
        actions = [{"action": "plan_authorized_lookup_with_budget",
                    "candidate_sources": list(_ROLE_SOURCES[role]), "automatic_query": False}]
    return {"role": role, "verification_status": state,
            "existing_layer_status": observed_status if isinstance(observed_status, str) and observed_status in
            {"complete", "partial", "failed"} else "unknown",
            "entity_count": len(names), **({"candidate_entities": names} if raw else {}),
            "verified": False, "gaps": gaps, "next_actions": actions}


def project_provider_review(targets: Sequence[Mapping[str, Any]], *,
                               evidence_values: str = "omit",
                               max_targets: int = MAX_TARGETS) -> dict[str, Any]:
    """Prepare a bounded, deterministic worklist from assembled closure targets.

    Default output contains role/status codes and local aliases, no target or
    entity values. Raw output is private case material and must not be sent to
    third parties. Source families describe known common origins, not a proof
    that different listed services are actually independent.
    """
    if evidence_values not in {"omit", "raw"}:
        raise ValueError("evidence_values must be omit or raw")
    if isinstance(max_targets, bool) or not isinstance(max_targets, int) or not 1 <= max_targets <= MAX_TARGETS:
        raise ValueError(f"max_targets must be between 1 and {MAX_TARGETS}")
    if any(not isinstance(target, Mapping) for target in targets):
        raise ValueError("closure targets must be objects")
    rows = []
    for index, target in enumerate(targets[:max_targets], 1):
        sources = normalize_source_status_map(target.get("source_status"))
        hit_families = sorted({source_family(provider) for provider, status in sources.items()
                               if status.get("status") == "hit" and
                               source_family(provider) != "unclassified"})
        raw = evidence_values == "raw"
        rows.append({"target_ref": f"target-{index:04d}",
                     "target_kind": target.get("kind") if target.get("kind") in ("ip", "domain", "url") else "unknown",
                     **({"target_value": target.get("value")} if raw else {}),
                     "roles": [_role_review(role, target, sources, raw) for role in ROLES],
                     "hit_source_count": sum(s.get("status") == "hit" for s in sources.values()),
                     "known_hit_source_families": hit_families,
                     "independence_verified": False})
    result = {"schema_version": SCHEMA_VERSION, "kind": "pre_report_provider_review",
            "evidence_values": evidence_values, "input_target_count": len(targets),
            "selected_target_count": len(rows), "truncated": len(targets) > len(rows),
            "status": "needs_review" if rows else "insufficient_input",
            "network_requests": 0, "automatic_retries": 0,
            "formal_report_generated": False, "operator_identity_asserted": False,
            "targets": rows}
    return result


def build_provider_review_plan(targets: Sequence[Mapping[str, Any]], *,
                               evidence_values: str = "omit",
                               max_targets: int = MAX_TARGETS) -> dict[str, Any]:
    """Public standalone plan: role projection plus one budgeted worklist.

    Multi-package composition calls project_provider_review per package and
    builds the worklist only once, with a single case-wide query budget.
    """
    result = project_provider_review(targets, evidence_values=evidence_values, max_targets=max_targets)
    result["source_worklist"] = build_source_worklist(result)
    return result


def build_source_worklist(plan: Mapping[str, Any], *, query_budget: int = 32) -> dict[str, Any]:
    """Deduplicate role work per target/provider; propose, never execute I/O.

    A request-count budget is not a monetary quota. Existing hits are reviewed,
    negatives retained, and access failures require action rather than blind
    retries. Unknown observation times always remain a separate review task.
    """
    if isinstance(query_budget, bool) or not isinstance(query_budget, int) or not 0 <= query_budget <= 1000:
        raise ValueError("invalid_query_budget")
    targets = plan.get("targets")
    if not isinstance(targets, list):
        raise ValueError("invalid_provider_plan")
    rows = []
    proposed = 0
    for target in targets:
        if not isinstance(target, Mapping) or not isinstance(target.get("target_ref"), str):
            raise ValueError("invalid_provider_target")
        providers: dict[str, dict[str, Any]] = {}
        roles = target.get("roles")
        if not isinstance(roles, list):
            raise ValueError("invalid_provider_roles")
        for role in roles:
            if not isinstance(role, Mapping) or role.get("role") not in ROLES:
                raise ValueError("invalid_provider_role")
            name = str(role["role"])
            existing = {action.get("provider"): action for action in role.get("next_actions", [])
                        if isinstance(action, Mapping) and isinstance(action.get("provider"), str)}
            for provider in _ROLE_SOURCES[name]:
                row = providers.setdefault(provider, {"roles": [], "status": "not_queried"})
                row["roles"].append(name)
                if provider in existing:
                    status = existing[provider].get("status")
                    action = existing[provider].get("action")
                    # All role views of one source must be consistent.
                    if row["status"] not in ("not_queried", status):
                        raise ValueError("inconsistent_source_views")
                    row["status"], row["action"] = status, action
        for provider, row in providers.items():
            state = row["status"]
            # The Censys host lookup requires an explicit IP kind, including for unknown input.
            needs_ip = ((provider == "censys" and target.get("target_kind") != "ip")
                        or (target.get("target_kind") in ("domain", "url")
                            and provider in _IP_ONLY_WORKLIST_PROVIDERS))
            if state == "not_queried" and needs_ip:
                outcome = "await_resolved_ip_evidence"
                action = "bind_observed_or_time_scoped_resolved_ip_before_source_query"
            elif state == "not_queried":
                proposed += 1
                outcome = "proposed_within_budget" if proposed <= query_budget else "deferred_query_budget"
                action = "check_access_disclosure_and_observation_window_before_query"
            else:
                outcome = "review_existing_outcome"
                action = row.get("action", "review_source_status")
            rows.append({"target_ref": target["target_ref"], "provider": provider,
                         "target_kind": target.get("target_kind", "unknown"),
                         "resolved_ip_prerequisite": needs_ip,
                         "source_family": source_family(provider), "roles": row["roles"],
                         "source_status": state, "state": outcome, "action": action,
                         "source_access": source_access_summary(provider),
                         "automatic_query": False})
    return {"kind": "provider_source_worklist", "items": rows,
            "query_budget": query_budget, "proposed_query_count": min(proposed, query_budget),
            "deferred_query_count": max(0, proposed - query_budget),
            "network_requests": 0, "cost_budget_verified": False,
            "observation_time_review_required": True,
            "service_operator_requires_authorized_first_party_review": True}


# ---------------------------------------------------------------------------
# Offline provider evidence request directory (rules/provider_subpoena_catalog.yaml).
# Purely offline lookups: no network, no automatic submission, no credentials.
# ---------------------------------------------------------------------------

#: Valid infrastructure roles; IM/SMS/payment services carry no infrastructure role.
_CATALOG_ROLES = frozenset({"hosting_provider", "edge_provider"})
_CATALOG_CATEGORIES = frozenset({
    "cloud", "cdn", "idc", "dns", "object_storage", "im", "sms", "payment",
})
#: Reference kinds; anything else is treated as public policy only.
_REFERENCE_KINDS = frozenset({"law_enforcement_guidelines", "public_policy"})
_EDGE_TEMPLATE = "cdn_edge"
_HOSTING_TEMPLATE = "cloud_tenant"


def load_provider_subpoena_catalog() -> dict[str, Any]:
    """Load the offline provider evidence request directory; bad shape -> empty entries.

    The catalog never supplies contacts or legal entities for unverified leads:
    those entries must fall back to the generic evidence templates and manual
    verification of the actual intake channel before any letter is sent.
    """
    from fxapk.core.registry import load_rules

    data = load_rules("provider_subpoena_catalog")
    if not isinstance(data, dict) or data.get("kind") != "provider_subpoena_catalog":
        return {"schema_version": 1, "kind": "provider_subpoena_catalog",
                "providers": [], "generic_templates": {}, "load_error": True}
    return data


def catalog_providers(catalog: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """Validate and return provider entries; invalid entries dropped, never raised."""
    cat = dict(load_provider_subpoena_catalog() if catalog is None else catalog)
    raw = cat.get("providers")
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for entry in raw:
        if not isinstance(entry, dict) or not isinstance(entry.get("provider_id"), str):
            continue
        roles = [r for r in (entry.get("roles") or [])
                 if isinstance(r, str) and r in _CATALOG_ROLES]
        categories = [c for c in (entry.get("categories") or [])
                      if isinstance(c, str) and c in _CATALOG_CATEGORIES]
        if not categories:
            continue
        intake = entry.get("intake")
        if not isinstance(intake, dict):
            intake = {"status": "unverified_lead"}
        status = intake.get("status")
        if status not in {"verified_official", "unverified_lead"}:
            status = "unverified_lead"
        references = []
        if status == "verified_official":
            for ref in intake.get("references") or []:
                # 离线书目参考：只认 publisher + title + reviewed_on 三者齐全的条目，
                # **不接受 URL**（不内嵌、不重构生产链接——扫描器不留豁免）。缺任一项
                # 或带 url 的一律降格，绝不默不作声地当已核验保留。
                if (isinstance(ref, dict) and isinstance(ref.get("publisher"), str)
                        and ref["publisher"].strip()
                        and isinstance(ref.get("title"), str) and ref["title"].strip()
                        and isinstance(ref.get("reviewed_on"), str) and ref["reviewed_on"].strip()
                        and not ref.get("url")):
                    kind = ref.get("kind")
                    references.append({"publisher": ref["publisher"].strip(),
                                       "title": ref["title"].strip(),
                                       "reviewed_on": ref["reviewed_on"].strip(),
                                       "kind": kind if kind in _REFERENCE_KINDS
                                       else "public_policy"})
            if not references:
                status = "unverified_lead"
        template_key = entry.get("evidence_template")
        keywords = [k.strip() for k in (entry.get("match_keywords") or [])
                    if isinstance(k, str) and k.strip()]
        # Edge-identity aliases: only ever select the edge role (never hosting/origin).
        edge_keywords = ([k.strip() for k in (entry.get("edge_keywords") or [])
                          if isinstance(k, str) and k.strip()]
                         if "edge_provider" in roles else [])
        out.append({"provider_id": entry["provider_id"],
                    "name": entry.get("name") if isinstance(entry.get("name"), str) else entry["provider_id"],
                    "market": entry.get("market") if entry.get("market") in {"domestic", "international"} else "unknown",
                    "categories": categories, "roles": roles,
                    "match_keywords": keywords,
                    "edge_keywords": edge_keywords,
                    "intake_status": status,
                    "references": references,
                    "evidence_template": template_key if isinstance(template_key, str) else ""})
    return out


def generic_evidence_template(template_key: str,
                              catalog: Mapping[str, Any] | None = None) -> list[str]:
    """Return the generic evidence-to-request items for a template key; unknown -> []."""
    cat = dict(load_provider_subpoena_catalog() if catalog is None else catalog)
    templates = cat.get("generic_templates")
    if not isinstance(templates, dict):
        return []
    block = templates.get(template_key)
    if not isinstance(block, dict):
        return []
    items = block.get("evidence_to_request")
    return [str(i) for i in items if isinstance(i, str) and i.strip()] if isinstance(items, list) else []


_ASCII_KEYWORD = re.compile(r"[a-z0-9]+(?:[ ]+[a-z0-9]+)*")
_HOST_SUFFIXES = r"(?:com\.cn|com|net|cn)"


@functools.lru_cache(maxsize=512)
def _keyword_pattern(keyword: str) -> re.Pattern[str] | None:
    """Conservative matcher: standalone token, or exact registrable domain label.

    ASCII tokens must not touch letters, digits, ``.``, ``-`` or ``_`` (so ``laws`` and
    ``aws.example.test`` never select AWS); a keyword is also accepted as the label right
    before a public suffix (``host.<keyword>.com``). Non-ASCII aliases only need non-ASCII-
    alphanumeric neighbours. Unsupported keyword shapes never match.
    """
    kw = keyword.strip().lower()
    if not kw:
        return None
    if kw.isascii():
        if not _ASCII_KEYWORD.fullmatch(kw):
            return None
        body = r"\s+".join(re.escape(w) for w in kw.split())
        token = rf"(?<![a-z0-9._-]){body}(?![a-z0-9_-]|\.[a-z0-9])"
        if " " in kw:
            return re.compile(token)
        label = rf"(?:(?<![a-z0-9._-])|(?<=[a-z0-9-]\.)){body}\.{_HOST_SUFFIXES}(?![a-z0-9._-])"
        return re.compile(rf"{token}|{label}")
    return re.compile(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])")


def _keyword_hits(text: str, keywords: Sequence[Any]) -> list[str]:
    lowered = text.lower()
    hits = []
    for k in keywords:
        pattern = _keyword_pattern(k) if isinstance(k, str) else None
        if pattern is not None and pattern.search(lowered):
            hits.append(k)
    return hits


def match_catalog_providers(text: str,
                            catalog: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """Match redacted cloud clue text (org/ASN/hostname fragments) to catalog entries.

    Keyword match is a candidate hint only: edge stays distinct from origin, and no
    entry here is ever the service operator. Deterministic, offline, case-insensitive,
    token/domain-label bounded (see ``_keyword_pattern``).
    """
    if not isinstance(text, str) or not text.strip():
        return []
    if len(text) > MAX_HINT_CHARS:
        # Overlong untrusted recipient text: never interpret a truncated, ambiguous
        # fragment as provider evidence.
        return []
    lowered = text.lower()
    entries = catalog_providers(catalog)
    spans: list[list[tuple[str, list[tuple[int, int]]]]] = []
    for entry in entries:
        per = []
        for k in [*entry["match_keywords"], *entry.get("edge_keywords", [])]:
            pattern = _keyword_pattern(k)
            found = [m.span() for m in pattern.finditer(lowered)] if pattern else []
            if found:
                per.append((k, found))
        spans.append(per)
    # Overlapping aliases (腾讯云 inside 腾讯云通信): a keyword whose every occurrence lies
    # inside a longer alias hit of another entry is not its own evidence.
    out = []
    for i, entry in enumerate(entries):
        others = [s for j, per in enumerate(spans) if j != i for _k, ss in per for s in ss]
        hits = [k for k, ss in spans[i]
                if any(not any(o[0] <= a and b <= o[1] and o[1] - o[0] > b - a
                               for o in others) for a, b in ss)]
        if hits:
            matched = {**entry, "matched_keywords": sorted(hits)}
            if not set(hits) & set(entry["match_keywords"]):
                # Only an edge-identity alias hit: candidate edge role only.
                matched["roles"] = ["edge_provider"]
            out.append(matched)
    return out


def _name_matches(name: object, keywords: Sequence[Any]) -> bool:
    """层名是否关键字命中该条目。未知名/空名/非串 → False（未观测，绝不按名字猜测）。"""
    return isinstance(name, str) and bool(name.strip()) and bool(_keyword_hits(name, keywords))


#: Positively recognised host role/category pairs as emitted by
#: ``attribution._hosting_provider``. CDN/security_proxy and unknown values never qualify.
_HOSTING_ROLE_BY_CATEGORY = {"cloud": "cloud_host", "idc": "idc_host",
                             "hosting_reseller": "hosting_reseller"}
_SHARED_HOSTING_SIGNALS = frozenset({"origin_asn_category"})


def _independent_hosting_row(hosting: Mapping[str, Any]) -> bool:
    """Hosting row is an explicitly recognised host layer with corroborating evidence.

    Fail closed: ``category`` and ``role`` MUST both be present and form a recognised
    cloud/IDC/hosting-reseller pair; CDN, proxy, ``security_proxy``, unknown, malformed or
    conflicting values (including any plural ``categories``/``roles`` disagreeing) never
    admit hosting. Legacy rows without ``matched_signals``, malformed signal lists and
    ASN-only rows never admit hosting either.
    """
    signals = hosting.get("matched_signals")
    if not isinstance(signals, list) or not signals:
        return False
    if not all(isinstance(s, str) and s for s in signals):
        return False
    if not any(s not in _SHARED_HOSTING_SIGNALS for s in signals):
        return False
    category, role = hosting.get("category"), hosting.get("role")
    if not isinstance(category, str) or not isinstance(role, str):
        return False
    category, role = category.strip().lower(), role.strip().lower()
    if _HOSTING_ROLE_BY_CATEGORY.get(category) != role:
        return False
    for field, expected in (("categories", category), ("roles", role)):
        if field not in hosting:
            continue
        values = hosting[field]
        if not isinstance(values, (list, tuple)) or not values:
            return False
        if not all(isinstance(v, str) and v.strip().lower() == expected for v in values):
            return False
    return True


def observed_catalog_roles(entry: Mapping[str, Any],
                           attribution: Mapping[str, Any] | None) -> list[str]:
    """Roles positively observed for ``entry`` in projected (redacted) attribution layers.

    Only the role's own layer name counts: an edge-layer match yields edge only and never
    implies hosting/origin or operator. The domain-level projection ``domain_edge_provider``
    counts for the edge role even when ``ips`` is empty: the report already projected it
    from offline evidence (CNAME chain / distribution label), so an IP-less domain still
    reads as edge-observed. Pure shared-network evidence is never an observation here:
    a hosting layer whose only matched signal is the origin ASN category
    (``matched_signals == ["origin_asn_category"]``) and an unnamed or fronting-fingerprint-
    only edge candidate (``name is None`` / ``tier == "clustered"``) do not count.
    Shared signals (JA4 etc.) are never read here, and nothing promotes a provider
    to operator.
    """
    att = _mapping(attribution)
    if not att:
        return []
    keywords = entry.get("match_keywords") or []
    edge_keywords = [*keywords, *(entry.get("edge_keywords") or [])]
    roles = entry.get("roles") or []
    found: set[str] = set()
    # Domain-level edge: already projected offline (CloudFront CNAME / tenant distribution
    # label). Requires no per-IP rows; an IP-less domain with this projection is edge-observed.
    dep = _mapping(att.get("domain_edge_provider"))
    if ("edge_provider" in roles and dep.get("name")
            and _name_matches(dep.get("name"), edge_keywords)):
        found.add("edge_provider")
    ips = att.get("ips")
    for layer in ips if isinstance(ips, list) else []:
        if not isinstance(layer, Mapping):
            continue
        edge = _mapping(layer.get("edge_provider"))
        # Unnamed edge (fronting fingerprint only, tier clustered) is not a named observation.
        if ("edge_provider" in roles and edge.get("name")
                and _name_matches(edge.get("name"), edge_keywords)):
            found.add("edge_provider")
        hosting = _mapping(layer.get("hosting_provider"))
        if ("hosting_provider" in roles and hosting.get("name")
                and _name_matches(hosting.get("name"), keywords)
                and _independent_hosting_row(hosting)):
            found.add("hosting_provider")
    return [r for r in ("edge_provider", "hosting_provider") if r in found]


def catalog_request_route(entry: Mapping[str, Any],
                          attribution: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Pick evidence templates per positively observed role; else an unknown candidate route.

    ``route``: ``service`` (no infrastructure role), ``observed`` or ``unknown_candidate``.
    ``templates`` is a list of ``(role, template_key)``; role ``None`` for service entries.
    """
    own = str(entry.get("evidence_template") or "")
    roles = [r for r in entry.get("roles") or [] if r in _CATALOG_ROLES]
    if not roles:
        return {"route": "service", "roles": [], "templates": [(None, own)]}
    hosting = own if own and own != _EDGE_TEMPLATE else _HOSTING_TEMPLATE

    def key(role: str) -> str:
        if role == "edge_provider":
            return own if own in {_EDGE_TEMPLATE, "dns_operator"} else _EDGE_TEMPLATE
        return hosting

    observed = observed_catalog_roles(entry, attribution)
    if observed:
        return {"route": "observed", "roles": observed,
                "templates": [(r, key(r)) for r in observed]}
    ordered = [r for r in ("edge_provider", "hosting_provider") if r in roles]
    return {"route": "unknown_candidate", "roles": ordered,
            "templates": [(r, key(r)) for r in ordered]}

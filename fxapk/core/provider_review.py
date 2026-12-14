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
from urllib.parse import urlsplit

from fxapk.core import forensic, infra, origin_check, tld_policy
from fxapk.core.leads import is_redacted_cloud_provider_credential_value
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


_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_VERIFIED_OPERATOR_SOURCES = frozenset({
    "subpoena_return",
    "tls_certificate_ov_ev",
    "icp_filing",
})


def _verified_service_operator_evidence(
    target: Mapping[str, Any],
) -> tuple[str, str, str] | None:
    """Return ``(name, source, status)`` iff ``actual_service_operator`` has verified positive proof."""
    block = _mapping(target.get("actual_service_operator"))
    ev = _mapping(block.get("evidence"))
    source = ev.get("source")
    raw_name = ev.get("name")
    if not (isinstance(source, str) and source in _VERIFIED_OPERATOR_SOURCES):
        return None
    if not isinstance(raw_name, str) or not raw_name.strip():
        return None
    name = raw_name.strip()
    if source == "subpoena_return":
        ret_id = ev.get("return_id")
        src_sha = ev.get("source_sha256")
        claims_sha = ev.get("claims_sha256")
        if not (
            isinstance(ret_id, str) and ret_id.strip()
            and isinstance(src_sha, str) and _SHA256_RE.fullmatch(src_sha)
            and isinstance(claims_sha, str) and _SHA256_RE.fullmatch(claims_sha)
        ):
            return None
        return name, source, "complete"
    if source == "tls_certificate_ov_ev":
        cert_type = ev.get("cert_type")
        cert_sha = ev.get("certificate_sha256")
        if cert_type not in {"OV", "EV"} or not (
            isinstance(cert_sha, str) and _SHA256_RE.fullmatch(cert_sha)
        ):
            return None
        return name, source, "partial"
    if source == "icp_filing":
        lic = ev.get("license_no")
        if not isinstance(lic, str) or not lic.strip():
            return None
        return name, source, "partial"
    return None


def _role_review(role: str, target: Mapping[str, Any], sources: Mapping[str, Any],
                 raw: bool) -> dict[str, Any]:
    layer = _mapping(_mapping(target.get("layers")).get(_ROLE_LAYER.get(role, "")))
    evidence = _mapping(layer.get("evidence"))
    names = _entity_names(evidence, _ENTITY_FIELDS.get(role, ()))
    observed_status = layer.get("status")
    verified_flag = False
    verified_op: tuple[str, str, str] | None = None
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
        # Infrastructure/closure completeness is never operator identity proof;
        # only the 3 verified positive operator sources may populate this role.
        verified_op = _verified_service_operator_evidence(target)
        if verified_op is not None:
            names = [verified_op[0]]
            observed_status = verified_op[2]
            verified_flag = verified_op[1] == "subpoena_return"
        else:
            names = []
            observed_status = "unknown"
    state = (
        "verified"
        if verified_flag
        else (
            "multiple_scoped_candidates" if len(names) > 1
            else "candidate_requires_review" if names
            else "unresolved"
        )
    )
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
        if verified_op is not None:
            actions = [{
                "action": "review_verified_service_operator_evidence",
                "operator_source": verified_op[1],
                "automatic_query": False,
            }]
        else:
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
            **({"operator_source": verified_op[1]} if verified_op is not None else {}),
            "verified": verified_flag, "gaps": gaps, "next_actions": actions}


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
    operator_asserted = any(
        role_row.get("role") == "service_operator" and role_row.get("verified") is True
        for row in rows
        for role_row in row.get("roles", [])
    )
    result = {"schema_version": SCHEMA_VERSION, "kind": "pre_report_provider_review",
            "evidence_values": evidence_values, "input_target_count": len(targets),
            "selected_target_count": len(rows), "truncated": len(targets) > len(rows),
            "status": "needs_review" if rows else "insufficient_input",
            "network_requests": 0, "automatic_retries": 0,
            "formal_report_generated": False, "operator_identity_asserted": operator_asserted,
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


# ---------------------------------------------------------------------------
# Deterministic evidenced actionability (never ownership likelihood).
# ---------------------------------------------------------------------------

ACTIONABILITY_TIERS: tuple[str, ...] = (
    "blocked",
    "insufficient_evidence",
    "review_required",
    "actionable_draft_ready",
)


def _extract_target_key_and_host(kind: str, value: object) -> tuple[str, str]:
    """Normalize a target value into ``(match_key, host)`` without I/O."""
    if not isinstance(value, str) or not value.strip():
        return "", ""
    text = value.strip()
    if kind == "url":
        try:
            host = (urlsplit(text).hostname or "").strip().lower().rstrip(".")
        except ValueError:
            return "", ""
        if not host:
            return "", ""
        return infra.match_key("domain", host), host
    if kind in {"domain", "ip"}:
        normalized = infra.match_key(kind, text)
        return normalized, (normalized if kind == "domain" else "")
    return "", ""


_UNKNOWN_ENTITY_NAMES = frozenset({"unknown", "n/a", "none", "null", "unattributed", "未知"})
_WORD_CHAR_RE = re.compile(r"[^\W_]")


def _norm_entity(text: str) -> str:
    return " ".join(text.strip().lower().split())


def _nonempty_fields(item: Mapping[str, Any], fields: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for field in fields:
        value = item.get(field)
        if isinstance(value, str) and value.strip():
            out.append(value.strip())
    return out


def _layer_role_entities(role: str, evidence: Mapping[str, Any]) -> list[str]:
    fields = _ENTITY_FIELDS.get(role, ())
    names: set[str] = set()
    if role == "hosting_provider":
        if _independent_hosting_row(evidence):
            names.update(_nonempty_fields(evidence, fields))
        per_ip = evidence.get("per_ip")
        if isinstance(per_ip, Mapping):
            for item in per_ip.values():
                if isinstance(item, Mapping) and _independent_hosting_row(item):
                    names.update(_nonempty_fields(item, fields))
        return sorted(names)

    top_names = _nonempty_fields(evidence, fields)
    names.update(top_names)
    if role == "origin_network" and top_names:
        asn = evidence.get("asn")
        if isinstance(asn, int) and not isinstance(asn, bool) and asn > 0:
            names.add(f"AS{asn}")
    per_ip = evidence.get("per_ip")
    if isinstance(per_ip, Mapping):
        for item in per_ip.values():
            if isinstance(item, Mapping):
                item_names = _nonempty_fields(item, fields)
                names.update(item_names)
                if role == "origin_network" and item_names:
                    asn = item.get("asn")
                    if isinstance(asn, int) and not isinstance(asn, bool) and asn > 0:
                        names.add(f"AS{asn}")
    return sorted(names)


def _reported_infrastructure_entities(
    target: Mapping[str, Any], attribution: Mapping[str, Any]
) -> tuple[list[str], dict[str, list[str]]]:
    """Collect review-only role hints; this input has no admitted role evidence."""
    found: set[str] = set()
    by_role: dict[str, set[str]] = {
        role: set() for role in ROLES if role != "service_operator"
    }
    layers = _mapping(target.get("layers"))
    for role, layer_name in _ROLE_LAYER.items():
        layer = _mapping(layers.get(layer_name))
        if layer.get("status") != "complete":
            continue
        evidence = _mapping(layer.get("evidence"))
        names = _layer_role_entities(role, evidence)
        if names:
            found.add(role)
            by_role[role].update(names)
    # An origin edge-provider name is a hint, not evidence of the edge role.
    dep = _mapping(attribution.get("domain_edge_provider"))
    dep_name = dep.get("name")
    if isinstance(dep_name, str) and dep_name.strip():
        found.add("edge_provider")
        by_role["edge_provider"].add(dep_name.strip())
    ips = attribution.get("ips")
    for layer in ips if isinstance(ips, list) else ():
        if not isinstance(layer, Mapping):
            continue
        rh = _mapping(layer.get("resource_holder"))
        rh_name = rh.get("name")
        if isinstance(rh_name, str) and rh_name.strip():
            found.add("resource_holder")
            by_role["resource_holder"].add(rh_name.strip())
        on = _mapping(layer.get("origin_network"))
        asn = on.get("asn")
        if isinstance(asn, int) and not isinstance(asn, bool):
            found.add("origin_network")
            if asn > 0:
                by_role["origin_network"].add(f"AS{asn}")
            by_role["origin_network"].update(
                _nonempty_fields(on, ("name", "holder", "asn_holder", "org"))
            )
        hp = _mapping(layer.get("hosting_provider"))
        hp_name = hp.get("name")
        if isinstance(hp_name, str) and hp_name.strip() and _independent_hosting_row(hp):
            found.add("hosting_provider")
            by_role["hosting_provider"].add(hp_name.strip())
        edge = _mapping(layer.get("edge_provider"))
        ip_edge_name = edge.get("name")
        if isinstance(ip_edge_name, str) and ip_edge_name.strip():
            found.add("edge_provider")
            by_role["edge_provider"].add(ip_edge_name.strip())

    ordered_roles = [role for role in ROLES if role != "service_operator" and role in found]
    ordered_entities = {role: sorted(by_role[role]) for role in ordered_roles}
    return ordered_roles, ordered_entities





def _is_exact_catalog_recipient(recipient_text: str, entry: Mapping[str, Any]) -> bool:
    """True only when ``recipient_text`` names this single catalog entry and nothing else."""
    norm = _norm_entity(recipient_text)
    if not norm or norm in _UNKNOWN_ENTITY_NAMES:
        return False
    exact_aliases = {
        _norm_entity(alias)
        for alias in (
            entry.get("name"),
            entry.get("provider_id"),
            *(entry.get("match_keywords") or ()),
            *(entry.get("edge_keywords") or ()),
        )
        if isinstance(alias, str) and alias.strip()
    }
    if norm in exact_aliases:
        return True
    lowered = recipient_text.lower()
    covered = [False] * len(lowered)
    for kw in (*(entry.get("match_keywords") or ()), *(entry.get("edge_keywords") or ())):
        pattern = _keyword_pattern(kw) if isinstance(kw, str) else None
        if pattern is None:
            continue
        for match in pattern.finditer(lowered):
            for idx in range(match.start(), match.end()):
                covered[idx] = True
    if not any(covered):
        return False
    leftover = "".join(ch for idx, ch in enumerate(lowered) if not covered[idx])
    return _WORD_CHAR_RE.search(leftover) is None


def _recipient_has_evidenced_role(
    recipient_text: str,
    evidenced_by_role: Mapping[str, Sequence[str]],
    matched_catalog: Sequence[Mapping[str, Any]],
    catalog: Mapping[str, Any] | None,
) -> bool:
    """Return True iff the exact proposed recipient holds an evidenced role for this target."""
    norm_recipient = _norm_entity(recipient_text)
    if not norm_recipient or norm_recipient in _UNKNOWN_ENTITY_NAMES:
        return False
    if not matched_catalog:
        return any(
            _norm_entity(entity) == norm_recipient
            for entities in evidenced_by_role.values()
            for entity in entities
            if not match_catalog_providers(entity, catalog)
        )
    if len(matched_catalog) != 1:
        return False
    entry = matched_catalog[0]
    entry_id = entry.get("provider_id")
    entry_roles = set(entry.get("roles") or ())
    if (
        not isinstance(entry_id, str)
        or not entry_id
        or not entry_roles
        or not _is_exact_catalog_recipient(recipient_text, entry)
    ):
        return False
    matched_kws = set(entry.get("matched_keywords") or ())
    edge_kws = set(entry.get("edge_keywords") or ())
    recipient_edge_only = bool(matched_kws & edge_kws)
    for role, entities in evidenced_by_role.items():
        if role == "edge_provider":
            if "edge_provider" not in entry_roles:
                continue
        elif role == "hosting_provider":
            if recipient_edge_only or "hosting_provider" not in entry_roles:
                continue
        elif recipient_edge_only:
            continue
        for entity in entities:
            ev_matches = match_catalog_providers(entity, catalog)
            if len(ev_matches) != 1:
                continue
            ev_entry = ev_matches[0]
            if ev_entry.get("provider_id") != entry_id or not _is_exact_catalog_recipient(entity, ev_entry):
                continue
            ev_roles = set(ev_entry.get("roles") or ())
            if role == "edge_provider":
                if "edge_provider" in ev_roles:
                    return True
            elif role == "hosting_provider":
                if "hosting_provider" in ev_roles:
                    return True
            else:
                ev_matched_kws = set(ev_entry.get("matched_keywords") or ())
                if ev_matched_kws & set(ev_entry.get("match_keywords") or ()):
                    return True
    return False


def assess_evidenced_actionability(
    target: Mapping[str, Any],
    *,
    attribution: Mapping[str, Any] | None = None,
    enrichment: Mapping[str, Any] | None = None,
    catalog: Mapping[str, Any] | None = None,
    confirmed_subpoena_hop: bool = False,
    hop_independently_authenticated: bool = False,
    evidence_values: str = "omit",
) -> dict[str, Any]:
    """Deterministically summarize evidenced investigative actionability.

    This projection reports discrete evidenced readiness for human-authorized
    drafting; it is never an ownership likelihood score, never asserts operator
    identity, and performs zero network requests.
    """
    if evidence_values not in {"omit", "raw"}:
        raise ValueError("evidence_values must be omit or raw")
    if not isinstance(target, Mapping):
        raise ValueError("target must be a mapping")

    raw_kind = str(target.get("kind") or target.get("target_kind") or "").strip().lower()
    target_kind = raw_kind if raw_kind in {"domain", "ip", "url"} else "unknown"
    raw_value = target.get("value") if "value" in target else target.get("target_value")

    if isinstance(raw_value, str) and is_redacted_cloud_provider_credential_value(raw_value):
        return {
            "kind": "evidenced_actionability",
            "actionability": "blocked",
            "target_kind": target_kind,
            "observed_roles": [],
            "jurisdiction_candidate": forensic.JURIS_UNKNOWN,
            "signals": [],
            "review_gates": [
                "redacted_cloud_credential_marker",
                "service_operator_not_inferred",
            ],
            "evidenced_signal_count": 0,
            "ownership_likelihood_scored": False,
            "operator_identity_asserted": False,
            "requires_human_authorization": True,
            "automatic_provider_contact": False,
        }

    normalized_key, host = _extract_target_key_and_host(target_kind, raw_value)
    if not normalized_key:
        return {
            "kind": "evidenced_actionability",
            "actionability": "insufficient_evidence",
            "target_kind": target_kind,
            "observed_roles": [],
            "jurisdiction_candidate": forensic.JURIS_UNKNOWN,
            "signals": [],
            "review_gates": [
                "missing_or_invalid_target",
                "service_operator_not_inferred",
            ],
            "evidenced_signal_count": 0,
            "ownership_likelihood_scored": False,
            "operator_identity_asserted": False,
            "requires_human_authorization": True,
            "automatic_provider_contact": False,
        }

    enr = _mapping(enrichment) if enrichment is not None else _mapping(target.get("enrichment"))
    att = _mapping(attribution) if attribution is not None else _mapping(enr.get("attribution"))
    att_kind = str(att.get("target_kind") or "").strip().lower()
    att_key = None
    if att_kind == target_kind and att_kind in {"domain", "ip", "url"} and "target_value" in att:
        att_key, _ = _extract_target_key_and_host(att_kind, att["target_value"])
    reported_roles, reported_by_role = _reported_infrastructure_entities(
        target, att if att_key == normalized_key else {}
    )

    signals: set[str] = {f"reported_role_hint:{role}" for role in reported_roles}
    verified_op = _verified_service_operator_evidence(target)
    review_gates: set[str] = set()
    if verified_op is not None:
        signals.add(f"verified_service_operator:{verified_op[1]}")
    else:
        review_gates.add("service_operator_not_inferred")
    if att and att_key != normalized_key:
        review_gates.add("attribution_target_unbound")

    storage = origin_check.storage_address(host) if host else None
    if storage is not None:
        signals.add("storage_address_convention")
        review_gates.add("address_convention_not_ownership")

    suffix_match = tld_policy.provider_suffix_label(host) if host else None
    if suffix_match is not None:
        signals.add(f"suffix_product_role:{suffix_match.role}")

    cdn_hint = forensic.cdn_vendor(enr.get("dns"), enr.get("asn"))
    if cdn_hint:
        signals.add("cdn_edge_indicator")

    jurisdiction = forensic.classify_jurisdiction(
        host or normalized_key,
        dns=enr.get("dns"),
        asn=enr.get("asn"),
        shodan=enr.get("shodan"),
    )
    if jurisdiction == forensic.JURIS_DOMESTIC:
        signals.add("infrastructure_jurisdiction:domestic")
    elif jurisdiction == forensic.JURIS_FOREIGN:
        signals.add("infrastructure_jurisdiction:foreign")

    raw_recipient = target.get("where_to_request")
    if not isinstance(raw_recipient, str) or not raw_recipient.strip():
        raw_recipient = target.get("provider_hint")
    recipient_text = raw_recipient.strip() if isinstance(raw_recipient, str) else ""
    resolved_catalog = (
        (load_provider_subpoena_catalog() if catalog is None else catalog)
        if recipient_text
        else catalog
    )
    matched_catalog = (
        match_catalog_providers(recipient_text, resolved_catalog) if recipient_text else []
    )
    intake_statuses = {entry["intake_status"] for entry in matched_catalog}
    if "verified_official" in intake_statuses:
        signals.add("catalog_intake:verified_official")
    elif "unverified_lead" in intake_statuses:
        signals.add("catalog_intake:unverified_lead")

    raw_items = target.get("evidence_to_obtain")
    evidence_items = (
        [item.strip() for item in raw_items if isinstance(item, str) and item.strip()]
        if isinstance(raw_items, list)
        else []
    )
    has_request_scope = bool(recipient_text and evidence_items)
    if has_request_scope:
        signals.add("explicit_request_scope")
    else:
        review_gates.add("missing_recipient_or_evidence_scope")

    if confirmed_subpoena_hop:
        review_gates.add("subpoena_hop_reported_for_review")
        if not hop_independently_authenticated:
            review_gates.add("return_not_independently_authenticated")

    if (reported_roles == ["edge_provider"]) or (
        cdn_hint and "hosting_provider" not in reported_roles
    ):
        review_gates.add("edge_only_origin_unresolved")
    if "verified_official" not in intake_statuses:
        review_gates.add("intake_channel_requires_manual_verification")

    has_concrete_anchor = bool(reported_roles)
    recipient_evidenced = bool(
        has_request_scope
        and _recipient_has_evidenced_role(
            recipient_text, reported_by_role, matched_catalog, resolved_catalog
        )
    )
    has_any_signal = bool(
        has_concrete_anchor
        or storage is not None
        or suffix_match is not None
        or cdn_hint
        or matched_catalog
    )
    # Serialized layer and attribution projections do not carry admitted,
    # independently verified references for a specific recipient and role.
    # An exact name match can prioritize review, but cannot authorize a draft.
    if recipient_evidenced:
        review_gates.add("recipient_role_requires_admitted_evidence")
    if has_any_signal or confirmed_subpoena_hop:
        tier = "review_required"
    else:
        tier = "insufficient_evidence"

    priority = None
    if tier == "review_required" and recipient_evidenced:
        from fxapk.core._rd5_actionability import advisory_priority

        jur_code = (
            2 if jurisdiction == forensic.JURIS_DOMESTIC
            else 0 if jurisdiction == forensic.JURIS_FOREIGN
            else 1
        )
        priority = advisory_priority(jurisdiction=jur_code, authenticated=False, hop_depth=0)
    sorted_signals = sorted(signals)
    return {
        **({"review_priority": priority} if priority is not None else {}),
        "kind": "evidenced_actionability",
        "actionability": tier,
        "target_kind": target_kind,
        **({"target_key": normalized_key} if evidence_values == "raw" else {}),
        "observed_roles": [],
        "jurisdiction_candidate": jurisdiction,
        "signals": sorted_signals,
        "review_gates": sorted(review_gates),
        "evidenced_signal_count": len(sorted_signals),
        "ownership_likelihood_scored": False,
        "operator_identity_asserted": bool(verified_op is not None and verified_op[1] == "subpoena_return"),
        "requires_human_authorization": True,
        "automatic_provider_contact": False,
    }

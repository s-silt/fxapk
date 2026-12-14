"""Bounded diagnostics for digest; never promote reported checks to verified facts."""
from __future__ import annotations

from typing import Any

from fxapk.core.redact import scrub_pii

_KNOWN_PROVIDER_ROLES = frozenset({"edge_delivery", "hosting_or_network_provider"})
_MAX_TEXT_SCAN = 64
_MAX_PER_IP_ROLES = 32


# The closure evaluator emits complete/partial/failed; auto also records
# not_run and interrupted. Missing or invalid persisted values are not failures.
def closure_status_for_display(value: object) -> str | None:
    """Read the scope-projected status, retaining legacy surrounding whitespace tolerance."""
    if not isinstance(value, str):
        return None
    status = value.strip()
    return status if status in ("complete", "partial", "failed", "not_run", "interrupted") else None


def compact_capture_safety(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    rows = value.get("comparisons")
    if not isinstance(rows, list):
        return {}
    projected = []
    statuses = {"inconclusive", "reported_regression", "baseline_failed", "no_reported_regression"}
    for row in rows[:12]:
        if not isinstance(row, dict):
            continue
        status = row.get("status")
        regressions = row.get("regressions")
        gaps = row.get("gaps")
        projected.append({
            "round": row.get("round") if type(row.get("round")) is int else None,
            "baseline_round": row.get("baseline_round") if type(row.get("baseline_round")) is int else None,
            "status": status if isinstance(status, str) and status in statuses else "inconclusive",
            "regressions": [key for key in ("onboarding", "network") if isinstance(regressions, list) and key in regressions],
            "gap_count": len(gaps) if isinstance(gaps, list) else None,
            "condition_verification": "producer_declared_not_independently_verified",
            "causal_attribution": "not_established",
        })
    return {
        "comparisons": projected,
        "omitted_comparisons": len(rows) - len(projected),
        "non_interference_proven": False,
        "capture_done_means_business_success": False,
    }


def _text(value: object, redact: bool) -> str | None:
    if not isinstance(value, str):
        return None
    return (scrub_pii(value)[0] if redact else value)[:256]


def _texts(value: object, redact: bool) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in value[:_MAX_TEXT_SCAN]:
        if not isinstance(item, str) or not item.strip():
            continue
        rendered = _text(item.strip(), redact)
        if rendered and rendered not in seen:
            seen.add(rendered)
            out.append(rendered)
            if len(out) >= 8:
                break
    return out


def _provider_role(evidence: dict[str, Any], redact: bool) -> str:
    direct = _text(evidence.get("provider_role"), redact)
    if direct:
        return direct
    per_ip = evidence.get("per_ip")
    if isinstance(per_ip, dict) and 0 < len(per_ip) <= _MAX_PER_IP_ROLES:
        roles: set[str] = set()
        for item in per_ip.values():
            if not isinstance(item, dict):
                return "unknown"
            role = item.get("provider_role")
            if not isinstance(role, str) or role not in _KNOWN_PROVIDER_ROLES:
                return "unknown"
            roles.add(role)
        if len(roles) == 1:
            return next(iter(roles))
    return "unknown"


_VERIFIED_OPERATOR_SOURCES = frozenset({
    "subpoena_return",
    "tls_certificate_ov_ev",
    "icp_filing",
})


def _verified_operator_text(row: dict[str, Any], redact: bool) -> str:
    block = row.get("actual_service_operator")
    if not isinstance(block, dict):
        return "unknown"
    ev = block.get("evidence")
    if not isinstance(ev, dict):
        return "unknown"
    source = ev.get("source")
    if not isinstance(source, str) or source not in _VERIFIED_OPERATOR_SOURCES:
        return "unknown"
    name = _text(ev.get("name"), redact)
    return name if name and name.strip() else "unknown"


def _target(row: dict[str, Any], redact: bool) -> dict[str, Any]:
    layers = row.get("layers")
    layer = layers.get("request_target") if isinstance(layers, dict) else None
    evidence = layer.get("evidence") if isinstance(layer, dict) else None
    evidence = evidence if isinstance(evidence, dict) else {}
    sources = row.get("source_context")
    sources = sources if isinstance(sources, dict) else {}
    contexts = []
    for provider, context in sorted(sources.items(), key=lambda pair: str(pair[0])):
        if not isinstance(context, dict):
            continue
        query = context.get("query_time")
        contexts.append({
            "provider": _text(provider, redact),
            "source_family": _text(context.get("source_family"), redact),
            "query_time_status": query.get("status") if isinstance(query, dict) and query.get("status") in ("recorded", "unavailable") else "unavailable",
            "incident_time_correlation": "not_established",
            "same_family_counts_as_independent": False,
        })
        if len(contexts) >= 8:
            break
    return {
        "value": _text(row.get("value"), redact),
        "status": _text(row.get("status"), redact),
        "provider_candidate": _text(evidence.get("provider"), redact),
        "provider_role": _provider_role(evidence, redact),
        "required_identifiers": _texts(evidence.get("required_identifiers"), redact),
        "evidence_to_obtain": _texts(evidence.get("evidence_fields"), redact),
        "verification_questions": _texts(evidence.get("verification_questions"), redact),
        "legal_request_channel_status": "not_verified",
        "incident_time_correlation": "not_established",
        "service_operator": _verified_operator_text(row, redact),
        "sources": contexts,
        "omitted_sources": len(sources) - len(contexts),
        "establishes_business_ownership": False,
    }


def compact_request_targets(closure: dict[str, Any], *, redact: bool) -> dict[str, Any]:
    targets = closure.get("targets")
    if not isinstance(targets, list) or not targets:
        return {}
    rows = []
    for target in targets[:6]:
        if not isinstance(target, dict):
            continue
        row = _target(target, redact)
        resolved = target.get("resolved_ip_targets")
        if isinstance(resolved, list):
            children = [_target(child, redact) for child in resolved[:4] if isinstance(child, dict)]
            row["resolved_ip_candidates"] = children
            row["omitted_resolved_ips"] = len(resolved) - len(children)
        rows.append(row)
    return {"request_targets": rows, "omitted_request_targets": len(targets) - len(rows)}

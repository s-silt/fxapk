from __future__ import annotations

import json
import logging
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from functools import partial
from typing import Any

from fxapk.core.evidence_scope import project_serialized_lead
from fxapk.core.lead_review import ReviewIndex
from fxapk.core.models import ADVICE_INVESTIGATE, ADVICE_REVIEW, ADVICE_SKIP, EvidenceScope
from fxapk.core.observations import occurrence_id
from fxapk.core.restore import MANUAL_RESTORES_KEY, restore_index, restored_sources_for, strip_restored_downgrades
from fxapk.core.upload_config.presentation import filter_serialized_upload_report, project_upload
from fxapk.core.visibility import project_saved_java_visibility

logger = logging.getLogger(__name__)

_RANK = (ADVICE_SKIP, ADVICE_REVIEW, ADVICE_INVESTIGATE)
_LISTS = {"source_refs", "evidence_to_obtain", "sni_masquerade", "blocked_claims", "manual_restores"}
_RAW = (
    "base_advice", "advice", "downgrades", "legacy_effective_advice", "confidence", "subject",
    "where_to_request", "evidence_to_obtain", "shape_uncertain", "sni_masquerade", "source_refs",
    "role", "subject_role", "recipient_role", "scope", "run_id", "observation_window", "blocked_claims",
    "is_runtime_seen", "is_runtime_contact", "evidence_admission",
)
_PROJECTED = (
    "advice", "downgrades", "source_refs", "evidence_admission", "is_runtime_seen", "is_runtime_contact",
    "where_to_request", "subject", "evidence_to_obtain", "confidence", "base_advice",
    "shape_uncertain", "sni_masquerade",
)
_MISSING = object()
_REVIEW_FACTS = (
    "declaration", "reference", "consumed", "contacted", "bidirectional",
    "bridge_called", "bridge_registered", "draft_eligible", "operator_verified",
)
_METHOD_RANK = ("missing", "method_context", "exact")
_CONTACT_ISSUES = (
    "ambiguous_endpoint", "observation_conflict", "observation_unconfirmed", "capture_scope_mismatch",
    "flow_mismatch", "unrelated_contact", "observation_limit", "flow_limit", "binding_limit", "runtime_limit",
)
_ISSUES = {
    "declaration": ("reference_only",),
    "reference": ("receipt_mismatch", "unverified_receipt", "no_index_link", "partial_index", "index_mismatch",
                  "outside_method", "method_limit", "query_limit", "method_missing"),
    "consumed": ("ambiguous_endpoint", "origin_missing", "field_unbound", "field_scope_mismatch", "binding_limit"),
    "contacted": _CONTACT_ISSUES,
    "bidirectional": (*_CONTACT_ISSUES, "bidirectional_missing", "bidirectional_incomplete"),
    "bridge_called": ("bridge_scope_mismatch", "bridge_call_missing"),
    "bridge_registered": ("bridge_scope_mismatch",),
    "draft_eligible": ("recipient_or_request_missing",),
    "operator_verified": ("ambiguous_endpoint", "operator_unverified"),
}


def _canonical(item: object) -> str:
    return json.dumps(item, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _state(name: str, value: Any) -> str:
    if value is _MISSING:
        return "missing"
    if value is None:
        return "null"
    if name in _LISTS:
        if not isinstance(value, list):
            return "malformed"
        if not value:
            return "empty"
        if name == "source_refs":
            if not all(isinstance(ref, dict) for ref in value):
                return "malformed"
            if any(not isinstance(ref.get("source"), str) or not ref["source"].strip()
                   or ref.get("scope") in (None, EvidenceScope.LEGACY_UNSPECIFIED.value) for ref in value):
                return "unknown_source"
            if any(ref["scope"] not in (EvidenceScope.CASE_EVIDENCE.value, EvidenceScope.BATCH_REFERENCE.value)
                   for ref in value):
                return "malformed"
        elif not all(isinstance(v, str) for v in value):
            return "malformed"
    elif name in ("shape_uncertain", "is_runtime_contact", "is_runtime_seen"):
        if not isinstance(value, bool):
            return "malformed"
    elif name in ("downgrades", "evidence_admission", "observation_window"):
        if not isinstance(value, dict):
            return "malformed"
        if name == "downgrades" and not all(isinstance(v, str) for v in value.values()):
            return "malformed"
    elif not isinstance(value, str) or (name.endswith("advice") and value and value not in _RANK):
        return "malformed"
    return "empty" if value in ("", {}) else "recorded"


def _ordered(row: dict) -> dict:
    return {k: sorted(v, key=_canonical) if k in _LISTS and isinstance(v, list) else v for k, v in row.items()}


@dataclass
class _Entry:
    raw: dict
    effective: dict
    anchors: tuple[str, ...]
    review: Callable[[], dict | None] | None = None


def _anchors(row: dict) -> tuple[str, ...]:
    refs = row.get("source_refs")
    if not isinstance(refs, list):
        return ()
    anchors = set()
    for ref in refs:
        if not isinstance(ref, dict) or not isinstance(ref.get("source"), str) or not ref["source"].strip():
            continue
        try:
            anchor = occurrence_id(ref)
        except (TypeError, ValueError) as exc:
            logger.debug("线索观测坐标无法核验，保留其他来源（%s）", type(exc).__name__)
            continue
        if anchor:
            anchors.add(anchor)
    return tuple(sorted(anchors))


def _project(report: dict, raw: dict, row: dict | None, restored: set[tuple[str, str, str]]) -> dict:
    if row is None:
        return {"state": "withdrawn", "reason": "unbound_upload", "source_refs": [], "advice": None}
    clean = dict(row)
    sources = sorted(restored_sources_for(row, restored))
    if sources:
        strip_restored_downgrades(clean, restored)
    for field in ("base_advice", "legacy_effective_advice"):
        if not isinstance(clean.get(field), str):
            clean.pop(field, None)
    try:
        effective = project_serialized_lead(report, clean)
    except (TypeError, ValueError, OverflowError):
        return {"state": "unavailable", "reason": "malformed_evidence", "advice": None}
    result = {key: effective[key] for key in _PROJECTED if key in effective}
    result["state"] = "projected"
    if row.get("source_refs") != raw.get("source_refs"):
        result["reason"] = "unbound_upload"
    meta = report.get("meta")
    if isinstance(meta, dict) and MANUAL_RESTORES_KEY in meta:
        records = meta[MANUAL_RESTORES_KEY]
        result["manual_restores"] = sources if isinstance(records, list) else None
    return _ordered(result)


def _entries(report: dict, *, with_review: bool = False) -> list[_Entry]:
    meta = report.get("meta")
    restored = restore_index(meta)
    rows = [row for row in report["leads"] if isinstance(row, dict)]
    tagged = [{**row, "_diff_index": i} for i, row in enumerate(rows)]
    try:
        view = filter_serialized_upload_report({**report, "leads": tagged}, project_upload(meta))
        index = ReviewIndex(view) if with_review else None
    except (TypeError, ValueError, OverflowError):
        return [_Entry(_ordered(row), {"state": "unavailable", "reason": "malformed_evidence"}, ()) for row in rows]
    surviving = {row["_diff_index"]: row for row in view["leads"]}
    return [
        _Entry(_ordered(row), _project(view, row, surviving.get(i), restored), _anchors(row),
               partial(index.item, surviving[i]) if index and i in surviving else None)
        for i, row in enumerate(rows)
    ]


def _advice_counts(entries: Iterable[_Entry]) -> dict[str, int] | None:
    counts: Counter[str] = Counter()
    for entry in entries:
        if entry.effective["state"] == "unavailable":
            return None
        if entry.effective["state"] == "projected":
            value = entry.effective.get("advice")
            if not isinstance(value, str) or (value and value not in _RANK):
                return None
            counts[value or "(空)"] += 1
    return dict(counts)


def effective_counts(report: dict) -> dict[str, int] | None:
    if not isinstance(report.get("leads"), list) or any(not isinstance(r, dict) for r in report["leads"]):
        return None
    return _advice_counts(_entries(report))


def _basis(item: dict, key: str) -> str:
    parts = [item["id"][:12]]
    if key == "reference":
        methods = [m for m in item["methods"] if m["kind"] == item["claims"][key]]
        if methods:
            method = min(methods, key=_canonical)
            parts.extend(str(method.get(k) or "") for k in ("method", "location", "receipt", "index_key"))
        else:
            parts.append("meta.dex_query.receipts / meta.jadx_judgment_ledger")
    elif key == "draft_eligible":
        parts.append("leads.advice / leads.where_to_request / leads.evidence_to_obtain")
    elif key in ("declaration", "operator_verified"):
        parts.append("leads.source_refs / endpoints.evidences")
    else:
        kinds = {
            "consumed": ("consumed",), "contacted": ("contact", "bidirectional"),
            "bidirectional": ("bidirectional", "contact"), "bridge_called": ("call",), "bridge_registered": ("register",),
        }
        events = (e for e in item["observations"] if e["kind"] in kinds[key])
        event = min(events, key=lambda e: (kinds[key].index(e["kind"]), _canonical(e)), default={})
        if key == "consumed":
            parts.append("endpoints.enrichment.config_runtime_bindings")
        elif key.startswith("bridge_"):
            parts.append("leads.source_refs / meta.capture_rounds")
        else:
            parts.append("meta.runtime_observations")
        parts.extend(str(event.get(k) or "") for k in ("capture_ref", "round", "variant", "field_path", "pointer"))
        if flow := event.get("flow"):
            parts.extend(f"{k}={flow[k]}" for k in ("uid", "same_connection", "out_payload", "in_payload")
                         if type(flow.get(k)) in (bool, int))
    return " · ".join(filter(None, parts))


def _fact_value(item: dict | None, key: str) -> tuple[Any, str, int]:
    if item is None:
        return None, "withdrawn", 0
    claims = item["claims"]
    value = claims[key]
    rank = _METHOD_RANK.index(value) if key == "reference" else int(value)
    return value, "incomplete" if claims.get(key + "_incomplete") else "recorded", rank


def _reasons(item: dict | None, key: str) -> list[str]:
    if item is None:
        return ["unbound_upload"]
    if item["claims"][key] == "exact" or item["claims"][key] is True:
        return []
    issues = set(item["conflicts"] + item["gaps"])
    reasons = [code for code in ("no_admitted_source", *_ISSUES[key]) if code in issues]
    if key == "reference" and item["claims"][key] == "method_context":
        return reasons or ["context_only"]
    return reasons or [key + "_missing"]


def _review_fields(old: _Entry, new: _Entry) -> dict:
    before = old.review() if old.review else None
    after = new.review() if new.review else None
    changes = {}
    for key in _REVIEW_FACTS:
        a, left, old_rank = _fact_value(before, key)
        b, right, new_rank = _fact_value(after, key)
        if (a, left) == (b, right):
            continue
        if not (before and after) and not (old_rank or new_rank):
            continue
        changes["review_" + key] = {
            "old": a, "new": b, "old_state": left, "new_state": right, "weakened": old_rank > new_rank,
            "old_basis": _basis(before, key) if before else "unbound_upload",
            "new_basis": _basis(after, key) if after else "unbound_upload",
            "old_reasons": _reasons(before, key), "new_reasons": _reasons(after, key),
        }
    return changes


def _fields(old: _Entry, new: _Entry) -> dict:
    changes = {}
    for prefix, left, right, keys in (
        ("", old.raw, new.raw, _RAW),
        ("effective_", old.effective, new.effective, _PROJECTED),
        ("", old.effective, new.effective, ("manual_restores", "state", "reason")),
    ):
        for key in keys:
            a, b = left.get(key, _MISSING), right.get(key, _MISSING)
            if a is b or (a is not _MISSING and b is not _MISSING and _canonical(a) == _canonical(b)):
                continue
            changes[prefix + key] = {
                "old_state": _state(key, a), "new_state": _state(key, b),
                "old": None if a is _MISSING else a, "new": None if b is _MISSING else b,
            }
    changes.update(_review_fields(old, new))
    return changes


def _signals(old: dict, new: dict, fields: dict) -> list[str]:
    signals = []
    a, b = old.get("advice"), new.get("advice")
    if a in _RANK and b in _RANK and a != b:
        signals.append("promoted" if _RANK.index(b) > _RANK.index(a) else "demoted")
    if "where_to_request" in fields or "recipient_role" in fields or (
        "effective_where_to_request" in fields and old["state"] == new["state"] == "projected"
    ):
        signals.append("recipient_changed")
    if old.get("evidence_admission", {}).get("state") == "allowed" and (
        new.get("evidence_admission", {}).get("state") != "allowed"
        or (old.get("is_runtime_contact") and not new.get("is_runtime_contact"))
        or len(old["source_refs"]) > len(new["source_refs"])
    ):
        signals.append("eligibility_lost")
    return signals


def _groups(report: dict) -> dict[tuple[str, str], list[_Entry]]:
    by_key: dict[tuple[str, str], list[_Entry]] = defaultdict(list)
    for entry in _entries(report, with_review=True):
        by_key[entry.raw["category"], entry.raw["value"]].append(entry)
    for group in by_key.values():
        group.sort(key=lambda e: _canonical(e.raw))
    return by_key


def _matches(left: list[_Entry], right: list[_Entry]) -> list[tuple[int, int]]:
    def owners(items: list[_Entry]) -> dict[str, set[int]]:
        result: dict[str, set[int]] = defaultdict(set)
        for i, item in enumerate(items):
            for anchor in item.anchors:
                result[anchor].add(i)
        return result

    a, b = owners(left), owners(right)
    forward: dict[int, set[int]] = defaultdict(set)
    reverse: dict[int, set[int]] = defaultdict(set)
    for anchor in a.keys() & b.keys():
        if len(a[anchor]) == len(b[anchor]) == 1:
            i, = a[anchor]
            j, = b[anchor]
            forward[i].add(j)
            reverse[j].add(i)
    return sorted((i, j) for i, candidates in forward.items() if len(candidates) == 1
                  for j in candidates if len(reverse[j]) == 1)


def _context(report: dict) -> dict:
    meta = report.get("meta")
    if not isinstance(meta, dict):
        return {"blocked_claims_state": "missing" if "meta" not in report else "malformed"}
    result = {k: meta[k] for k in (
        "platform", "sample_sha256", "tool_version", "ruleset_digest", "run_id", "observation_window",
    ) if k in meta}
    visibility = project_saved_java_visibility(meta)
    if isinstance(visibility, dict):
        claims = visibility.get("blocked_claims", _MISSING)
        result["blocked_claims_state"] = _state("blocked_claims", claims)
        if isinstance(claims, list):
            result["blocked_claims"] = sorted(claims, key=_canonical)
    elif "visibility" not in meta:
        result["blocked_claims_state"] = "missing"
    else:
        result["blocked_claims_state"] = "null" if visibility is None else "malformed"
    return result


def compare_leads(old: dict, new: dict, comparison: Mapping[str, Any]) -> dict:
    result: dict[str, Any] = {
        "comparison": comparison, "added": [], "removed": [], "changed": [], "incomparable": [],
        "added_effective": [], "removed_effective": [],
        "context": {"old": _context(old), "new": _context(new)},
    }
    unchanged = 0
    if comparison["status"] == "not_compared":
        result["incomparable"].append({
            "reason": comparison["old"]["reason"] or comparison["new"]["reason"],
            "old": old.get("leads"), "new": new.get("leads"),
        })
        left, right = {}, {}
    else:
        left, right = _groups(old), _groups(new)
        result["advice_counts"] = [
            _advice_counts(entry for group in groups.values() for entry in group)
            for groups in (left, right)
        ]
    for category, value in sorted(left.keys() | right.keys()):
        key = category, value
        a, b = left.get(key, []), right.get(key, [])
        identity = {"category": category, "value": value}
        unique = len(a) == len(b) == 1
        pairs = [(0, 0)] if unique else _matches(a, b)
        for i, j in pairs:
            before, after = a[i], b[j]
            if "unavailable" in (before.effective["state"], after.effective["state"]):
                result["incomparable"].append({
                    **identity, "reason": "malformed_evidence", "old": [before.raw], "new": [after.raw],
                })
                continue
            try:
                fields = _fields(before, after)
            except (TypeError, ValueError, OverflowError) as exc:
                logger.debug("线索复核材料无法比较（%s）", type(exc).__name__)
                result["incomparable"].append({
                    **identity, "reason": "malformed_evidence", "old": [before.raw], "new": [after.raw],
                })
                continue
            if not fields:
                unchanged += 1
                continue
            review_signals = ["review_changed"] if any(k.startswith("review_") for k in fields) else []
            if any(f.get("weakened") for f in fields.values()):
                review_signals.append("review_weakened")
            result["changed"].append({
                **identity, "matched_by": "identity" if unique else "occurrence",
                "matched_occurrences": [] if unique else sorted(set(before.anchors) & set(after.anchors)),
                "old": before.raw, "new": after.raw, "fields": fields,
                "old_effective": before.effective, "new_effective": after.effective,
                "signals": _signals(before.effective, after.effective, fields),
                "review_signals": review_signals,
            })
        used_a, used_b = {i for i, _ in pairs}, {j for _, j in pairs}
        remaining_a = [e for i, e in enumerate(a) if i not in used_a]
        remaining_b = [e for j, e in enumerate(b) if j not in used_b]
        if remaining_a and remaining_b:
            result["incomparable"].append({
                **identity, "reason": "ambiguous_identity",
                "old": [e.raw for e in remaining_a], "new": [e.raw for e in remaining_b],
            })
        else:
            for label, remaining in (("added", remaining_b), ("removed", remaining_a)):
                result[label].extend(e.raw for e in remaining)
                result[label + "_effective"].extend(e.effective for e in remaining)
    result["counts"] = {
        "unchanged": unchanged,
        **{name: sum(name in row["review_signals"] for row in result["changed"])
           for name in ("review_changed", "review_weakened")},
        **{name: len(result[name]) for name in ("added", "removed", "changed", "incomparable")},
        **{name: sum(name in row["signals"] for row in result["changed"])
           for name in ("promoted", "demoted", "recipient_changed", "eligibility_lost")},
    }
    if comparison["status"] == "compared_report_values":
        paired = len(result["changed"]) + unchanged
        result["accounting"] = {
            side: {"total": len(report["leads"]), "paired": paired, "unpaired": len(result[label]),
                   "incomparable": sum(len(g[side]) for g in result["incomparable"])}
            for side, report, label in (("old", old, "removed"), ("new", new, "added"))
        }
    return result

from __future__ import annotations

import logging
import hashlib
import re
from collections.abc import Mapping
from dataclasses import asdict, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fxapk.core.integrity import sha256_canonical_json as digest

if TYPE_CHECKING:
    from fxapk.core.jadx_index import LoadedIndex
    from fxapk.core.models import Report

Row = dict[str, Any]


def rows(value: object) -> list[dict]:
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def mapping(value: object) -> Row:
    return value if isinstance(value, dict) else {}


def method_binding(sample: object, value: object, ev: Row, receipt: Row) -> str:
    provenance = mapping(ev.get("provenance"))
    return digest([
        "dex-method/1", sample, value, ev.get("source"), ev.get("location"), ev.get("locator"),
        [provenance.get(k) for k in ("member_path", "member_sha256", "member_ordinal", "receipt_id")],
        [receipt.get(k) for k in ("receipt_id", "sha256", "provider", "provider_version", "query_summary_sha256")],
    ])


def receipt_status(report: Mapping[str, object], value: object, ev: Row) -> str:
    if ev.get("source") != "static-dex-xref":
        return ""
    provenance = mapping(ev.get("provenance"))
    meta = mapping(report.get("meta"))
    stamp = provenance.get("method_binding")
    if not stamp:
        return "unverified_receipt"
    if ev.get("reference_status") != "referenced":
        return "receipt_mismatch"
    for record in rows(mapping(meta.get("dex_query")).get("receipts")):
        if record.get("receipt_id") != provenance.get("receipt_id"):
            continue
        if record.get("xref_verification") not in ("verified_against_apk", "parse_unavailable"):
            continue
        if record.get("xref_verification") == "verified_against_apk" and record.get("xref_verified") is not True:
            continue
        bindings = record.get("method_bindings")
        if not isinstance(bindings, list) or stamp not in bindings:
            continue
        if not any(
            member.get("name") == provenance.get("member_path")
            and member.get("ordinal") == provenance.get("member_ordinal")
            and member.get("sha256") == provenance.get("member_sha256")
            and member.get("status") not in ("failed", "skipped", "unsupported")
            for member in rows(record.get("members"))
        ):
            continue
        if method_binding(meta.get("sample_sha256"), value, ev, record) == stamp:
            return "exact"
    return "receipt_mismatch"


def _key(value: str) -> str:
    return value.removeprefix("JSBridge:")


def _anchor(meta: Row) -> list:
    return [meta.get("sample_sha256"), meta.get("jadx_index_key"), mapping(meta.get("jadx_query_sources")).get("sha256", "none"),
            mapping(meta.get("jadx_judgment_ledger")).get("digest")]


def _snapshot_hits(index: LoadedIndex, sources: dict[str, str], value: str, limit: int) -> LoadedIndex:
    token = re.compile(r"(?<![\w$])" + re.escape(value) + r"(?![\w$])")
    key = "sha256:" + hashlib.sha256(value.encode()).hexdigest()
    shards = []
    for shard in index.shards:
        postings = []
        files = shard.get("files")
        for name in files if isinstance(files, list) else []:
            if name not in sources or len(postings) >= limit:
                continue
            for line, text in enumerate(sources[name].splitlines(), 1):
                match = token.search(text)
                if match:
                    postings.append({"path": name, "line": line, "column": match.start() + 1, "value_digest": key})
                if len(postings) >= limit:
                    break
        shards.append({**shard, "postings": postings})
    return replace(index, shards=tuple(shards))


def indexed_links(index: LoadedIndex, values: list[str], meta: Row, *, max_hits: int = 24,
                  cache: str | None = None) -> Row:
    from fxapk.core.jadx_callpath import CallPathLimits, _index_methods, trace_callpath
    from fxapk.core.jadx_index import find_value_usage

    if index.manifest.index_key != meta.get("jadx_index_key"):
        raise ValueError("index_mismatch")
    methods, _ = _index_methods(index)
    callers: dict[str, set[str]] = {}
    for caller, (_, calls) in methods.items():
        for call in calls:
            if isinstance(call, Mapping):
                callers.setdefault(str(call["callee"]), set()).add(caller)
    result: Row = {}
    budget = 8
    sources: dict[str, str] | None = None
    source_gaps: list[str] = []
    ordered = list(dict.fromkeys(values))
    for value in ordered[:16]:
        linked: list[Row] = []
        gaps = set()
        hits = find_value_usage(index, _key(value))
        via = "postings"
        if not hits and cache and meta.get("jadx_query_sources") and 0 < len(_key(value)) <= 4096:
            from fxapk.core.jadx_sources import read_snapshot_sources

            if sources is None:
                sources, source_gaps = read_snapshot_sources(
                    Path(cache), index.manifest.index_key, meta["jadx_query_sources"],
                    expected_sample_sha256=meta["sample_sha256"],
                )
            gaps.update(source_gaps)
            via = "source_snapshot"
            if sources:
                hits = find_value_usage(_snapshot_hits(index, sources, _key(value), max_hits + 1), _key(value))
        if len(hits) > max_hits:
            gaps.add("method_limit")
        if index.coverage != "complete":
            gaps.add("partial_index")
        for hit in hits[:max_hits]:
            if not hit.class_context or not hit.method_context:
                gaps.add("outside_method")
                continue
            method = f"{hit.class_context}#{hit.method_context}"
            paths: list[dict] = []
            incoming = sorted(callers.get(hit.method_context.split("/")[0], set()) - {method})
            take = min(3, budget)
            if len(incoming) > take:
                gaps.add("caller_limit")
            for origin in incoming[:take]:
                budget -= 1
                trace = trace_callpath(index, origin, method,
                                       limits=CallPathLimits(max_depth=2, max_paths=3, max_visited=256, max_fanout=32))
                gaps.update(trace.reason_codes)
                for path in trace.paths:
                    paths.append({"nodes": list(path.nodes), "depth": len(path.edges),
                                  "edges": [asdict(edge) for edge in path.edges]})
            linked.append({
                "kind": "method_context", "method": method, "dex": hit.lineage.to_record(), "via": via,
                "location": f"{hit.relative_path}:{hit.line}:{hit.column}", "direction": "caller_to_reference",
                "branches": len(incoming), "paths": paths, "tool": index.manifest.jadx_version,
                "index_key": index.manifest.index_key, "aggregate_digest": index.manifest.aggregate_digest,
            })
        item = {"methods": linked, "gaps": sorted(gaps)}
        result[digest(value)] = {**item, "binding": digest([_anchor(meta), value, item])}
    return {"entries": result, "omitted": max(0, len(ordered) - 16)}


def method_context(meta: Row, value: str) -> tuple[list[Row], list[str]]:
    ledger = mapping(meta.get("jadx_judgment_ledger"))
    table = mapping(ledger.get("lead_references"))
    entry = mapping(mapping(table.get("entries")).get(digest(value)))
    if not entry:
        return [], [str(table.get("reason") or ("query_limit" if table.get("omitted") else "no_index_link"))]
    body = {k: entry.get(k) for k in ("methods", "gaps")}
    if (not all(_anchor(meta)) or ledger.get("replay_ok") is not True
            or entry.get("binding") != digest([_anchor(meta), value, body])):
        return [], ["index_mismatch"]
    gaps = body["gaps"]
    if not isinstance(gaps, list):
        return [], ["index_mismatch"]
    return rows(body["methods"]), [g for g in gaps if isinstance(g, str)]


def attach_index(report: Report, cache: str | None) -> None:
    from fxapk.core.jadx_index import JadxIndexStore, LoadedIndex

    meta = report.meta
    ledger = mapping(meta.get("jadx_judgment_ledger"))
    key = meta.get("jadx_index_key")
    if not cache or not key or not meta.get("sample_sha256") or ledger.get("replay_ok") is not True:
        return
    targets = [lead.value for lead in report.leads if lead.category.value == "REMOTE_CONFIG"
               or lead.value.startswith("JSBridge:")]
    targets.extend(lead.value for lead in report.leads if lead.category.value in ("IP", "DOMAIN"))
    if not targets:
        return
    try:
        index = JadxIndexStore(cache).load_index(key)
        if isinstance(index, LoadedIndex):
            ledger["lead_references"] = indexed_links(index, targets, meta, cache=cache)
        else:
            ledger["lead_references"] = {"reason": "index_unavailable"}
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        logging.getLogger(__name__).warning("JADX lead references unavailable", exc_info=True)
        ledger["lead_references"] = {"reason": "index_unavailable"}

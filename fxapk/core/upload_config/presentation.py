"""Shared, read-only projection for saved and freshly generated upload receipts.

A receipt can demonstrate internal consistency, not authenticate an input log.
Never render arbitrary saved URLs, claims, exception text or labels.
"""

from __future__ import annotations

from collections import Counter
from copy import deepcopy
from dataclasses import replace
from datetime import datetime
import re
from typing import Any

from fxapk.core.models import Endpoint, Lead

from .boundary_view import argument_view, boundary_view, engine_view
from .model import MAX_ROWS, Row, projection, target, unsupported_memory_limit


def _require(condition: object) -> None:
    if not condition:
        raise ValueError("invalid upload evidence")


def _count(n: object, limit: int = 30000) -> int:
    if type(n) is not int or not 0 <= n <= limit:
        raise ValueError("invalid counter")
    return n


def _sha(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _rows(rows: object, limit: int) -> list[Row]:
    if (
        not isinstance(rows, list)
        or len(rows) > limit
        or not all(isinstance(r, dict) for r in rows)
    ):
        raise ValueError("invalid evidence list")
    return rows


def _member(value: str) -> str:
    _require(isinstance(value, str) and 0 < len(value) <= 512)
    if (
        not re.fullmatch(r"[\w ./+~-]+", value)
        or any(s in ("", ".", "..") for s in value.split("/"))
        or re.search(r"\d{8,}|[A-Fa-f0-9]{24,}|(?i:token|password|secret|credential)", value)
    ):
        return "（文件名已省略）"
    return value


def _offset(v: str) -> int:
    _require(re.fullmatch(r"0x[0-9a-f]{1,8}", v))
    n = int(v, 16)
    _require(n < 16 << 20 and n % 4 == 0)
    return n


def _request(ref: Row) -> Row:
    load, call, callee = (_offset(ref[k]) for k in ("load", "call", "callee"))
    selectors = ref["selectors"]
    url, body, send = (_offset(selectors[k]) for k in ("url", "body", "send"))
    _require(call - load in (4, 8) and callee <= url < body < send < callee + 1024)
    safe: Row = {"selectors": True}
    label = ref.get("channel")
    if isinstance(label, str) and re.fullmatch(
        r"[a-zA-Z]{1,12}(?:zjc|mnc|mnemonic|seed|key|pk)\d{1,4}", label, re.I
    ):
        if 0 < load - _offset(ref["channel_load"]) <= 512:
            safe["channel"] = label
    return safe


def _destination(item: Row, platform: str, observed: set[tuple[str, str]]) -> Row:
    source, role = item["source"], item["role"]
    _require(
        item.get("runtime_observed") is False
        and item.get("body_verified") is False
        and item.get("reachability") == "unknown"
        and _sha(item["member_sha256"])
    )
    port = item["port"]
    if port is not None:
        _require(_count(port, 65535) > 0)
    value = item["url"]
    if value is None:
        _require(source == "config")
        value = item["host"]
        if port:
            value = (f"[{value}]" if ":" in value else value) + f":{port}"
    fields = target(value, allow_literal=source == "config")
    if fields is None:
        raise ValueError("invalid destination")
    # A redacted path may have been omitted altogether by the producer.
    if item.get("redacted") is True:
        fields["redacted"] = True
        if item["path"] is None and fields["path"] == "/" and fields["url"].rstrip("/") == value:
            fields.update(path=None, url=value)
    _require(all(item[k] == v and type(item[k]) is type(v) for k, v in fields.items()))
    fields.update(source=source, role=role, member=_member(item["member"]))
    if source == "native_window":
        _require(
            platform == "android" and role == "wallet_candidate" and _sha(item["window_sha256"])
        )
        _require(
            item["member"].endswith(".so")
            and 0
            <= _count(item["offset"], 32 << 20) - _count(item["window_start"], 32 << 20)
            <= 2048
        )
    else:
        _require(role in ("mnemonic", "private_key", "upload"))
        if source == "config":
            _require(0 < _count(item["field_index"], 65536))
        else:
            _require(
                source == "initializer"
                and platform == "ios"
                and (item["member"], item["member_sha256"]) in observed
            )
            _offset(item["slot"])
            _offset(item["write"])
            if item.get("request_reference") is not None:
                fields["request_reference"] = _request(item["request_reference"])
    return fields


def _trace(trace: Row, targets: list[Row]) -> Row:
    _require(
        trace["scope"] == "connect_attempt_only"
        and trace["source"] == "supplied_log"
        and _sha(trace["sha256"])
    )
    _require(
        all(
            _sha(trace["source_sha256"][name])
            for name in ("log.json", "runtime-check.json", "confirm.json")
        )
    )
    _require(
        re.fullmatch(r"[1-9][0-9]{0,9}", trace["pid"])
        and re.fullmatch(r"[0-9]{1,24}", trace["process_start"])
    )
    _count(trace["uid"], 2**32 - 1)
    ready = _count(trace["ready_line"], 20000)
    tap = datetime.fromisoformat(trace["action_at"])
    _require(ready and tap.tzinfo is not None)
    events = []
    used: set[int] = set()
    for ev in _rows(trace["events"], 64):
        opened, connected = (_count(ev[k], 20000) for k in ("open_line", "connect_line"))
        method = ev["method"]
        _require(ready < opened < connected and not used.intersection((opened, connected)))
        used.update((opened, connected))
        _require(method in (None, "POST", "PUT", "PATCH", "GET"))
        line = ev.get("method_line")
        if method is None:
            _require(line is None)
        elif "method_line" not in ev:
            method = None  # Legacy statement without an independently addressable line.
        else:
            line = _count(line, 20000)
            _require(opened < line < connected and line not in used)
            used.add(line)
        _require(
            _count(ev["thread"], 2**32 - 1) and datetime.fromisoformat(ev["observed_at"]) >= tap
        )
        _count(ev["elapsed_ms"], 1500)
        ids = ev["matches"]
        _require(isinstance(ids, list) and 0 < len(ids) <= len(targets))
        matched = [targets[_count(idx, len(targets) - 1)] for idx in ids]
        _require(len(set(ids)) == len(ids) and len({t["url"] for t in matched}) == 1)
        links = ev.get("dex_matches", [])
        _require(isinstance(links, list) and len(links) <= len(ids))
        _require(all(type(i) is int and i in ids for i in links) and len(set(links)) == len(links))
        _require(
            all(
                t["source"] == "native_window" and t["ip"] and t["path"] and not t["redacted"]
                for t in matched
            )
        )
        events.append({"open_line": opened, "connect_line": connected, "method": method})
    return {"events": events}


def _execution_details(lib: Row, row: Row, slots: set[int]) -> Row:
    strict = "return_check" in lib
    proof = {"return_kind", "return_site", "return_limit", "return_stub", "return_service"}
    boundary = {"boundary_observation", "boundary_review", "boundary_arguments"}
    if boundary.intersection(row):
        _require(strict and "boundary_review" in row and row["started"] and not row["completed"])
    if not strict:
        _require(not (proof | {"runtime_boundary", "guest_method_count", "once_completed"}).intersection(row))
        return {}
    _require(lib["return_check"] == "arm64-control-flow/1")
    if not row["started"]:
        _require(not (proof | {"runtime_boundary", "stop_site"}).intersection(row))
        _require(not _count(row.get("guest_method_count", 0)) and not _count(row.get("once_completed", 0)))
        return {}
    answer: Row = {
        "methods": _count(row["guest_method_count"], 4096),
        "once": _count(row["once_completed"], 64),
    }
    if row["completed"]:
        _require(not {"stop_site", "runtime_boundary"}.intersection(row))
        scan = row.get("static_scan", {})
        _require("stop_call" not in scan)
        site = _offset(row["return_site"])
        _require(_offset(row["entry"]) <= site < _offset(row["return_limit"]))
        if scan.get("status") == "scanned":
            final = _offset(row["entry"]) + 4 * (_count(scan["instruction_count"], 512) - 1)
            # RET and a modeled tail B both terminate the linear window. A
            # different path may return beyond it, never inside its prefix.
            _require(site >= final)
            if final == site and "stop" in scan:
                _require(scan["stop"] in ("branch", "return"))
                _require((scan["stop"] == "return") == (row["return_kind"] == "ret"))
        if row["return_kind"] == "modeled_tail_call":
            _require(row["return_service"] == "objc_release")
            _require(_offset(row["return_stub"]) != site)
        else:
            _require(row["return_kind"] == "ret" and not {"return_stub", "return_service"}.intersection(row))
        return {**answer, "site": hex(site), "verified_return": True, "exit_kind": row["return_kind"]}
    _require(not proof.intersection(row))
    expected = {
        "application_state_unavailable": "application_lifecycle",
        "external_runtime_registration": "method_registration",
    }.get(row["stop"])
    _require(row.get("runtime_boundary") == expected)
    _require(expected is not None or not boundary.intersection(row))
    if expected:
        if "engine_runtime" in lib:
            _require("boundary_review" in row)
        if "boundary_review" in row:
            answer["boundary"] = boundary_view(row, slots)
            if "boundary_arguments" in row:
                answer["argument_check"] = argument_view(row)
        if "stop_site" not in row:
            _require(answer.get("boundary", {}).get("status") == "unavailable")
    if "stop_site" in row:
        return {**answer, "site": hex(_offset(row["stop_site"]))}
    return answer


def _entry_view(lib: Row, raw: Row, gaps: list, count: int) -> Row:
    """Check exact associations. Never count a static instruction window as a run."""
    started = _count(lib["initializers_started"], count)
    if "initializer_runs" not in lib:
        _require("return_check" not in lib)
        _require(started == 1 and "initializers_completed" not in lib)
        _require(count == 1 or "additional_initializers_not_run" in gaps)
        return {"initializer_count": count, "started": 1, "completed": None, "entries": []}
    completed = _count(lib["initializers_completed"], started)
    rows = _rows(lib["initializer_runs"], 64)
    _require(len(rows) == count and (completed == count or "initializer_incomplete" in gaps))
    _require(started == count or "additional_initializers_not_run" in gaps)
    if "stop" in lib and "return_check" in lib:
        _require(lib["stop"] == next((r["stop"] for r in rows if not r["completed"]), "returned"))
    ties = {
        "read_indices": dict(enumerate(_rows(lib["reads"], 32))),
        "document_indices": dict(enumerate(_rows(lib["documents"], 32))),
    }
    target_links: set[tuple[int, int]] = set()
    slots: set[int] = set()
    for j, item in enumerate(_rows(raw["targets"], MAX_ROWS)):
        if item["source"] != "initializer" or item["member"] != lib["member"]:
            continue
        _require(item["member_sha256"] == lib["sha256"])
        slots.add(_offset(item["slot"]))
        writer = _count(item["initializer_index"], count - 1)
        target_links.add((writer, j))
        for repeat in _rows(item.get("additional_writes", []), count - 1):
            index = _count(repeat["initializer_index"], count - 1)
            _require(index > writer)
            _offset(repeat["write"])
            target_links.add((index, j))
            writer = index
    entries = []
    for i, row in enumerate(rows):
        _require(_count(row["index"], 63) == i)
        ran, done, stop = row["started"], row["completed"], row["stop"]
        _require(type(ran) is bool and type(done) is bool and isinstance(stop, str))
        _require(done == (stop == "returned") and (not done or ran))
        details = _execution_details(lib, row, slots)
        if ran:
            _offset(row["entry"])
            context = (
                "initial"
                if i == 0
                else "sequential"
                if rows[i - 1]["completed"]
                else "fresh_after_failure"
            )
            _require(row["context"] == context)
        indexes = row["target_indices"]
        _require(isinstance(indexes, list) and len(indexes) <= MAX_ROWS and (ran or not indexes))
        for j in indexes:
            target_links.remove((i, _count(j, MAX_ROWS - 1)))
        for key, items in ties.items():
            indexes = row[key]
            _require(
                isinstance(indexes, list) and len(indexes) <= MAX_ROWS and (ran or not indexes)
            )
            for index in indexes:
                link = items.pop(_count(index, MAX_ROWS - 1))
                _require(_count(link["initializer_index"], 63) == i)
        static = row.get("static_scan", {})
        scanned = static.get("status") == "scanned"
        if scanned:
            # A valid entry can be inspected even when the guest was never
            # started. Older scans may omit the stop reason and call count.
            _require(static.get("scope") == "entry_linear_static")
            entry = _offset(row["entry"])
            size = _count(static["instruction_count"], 512)
            _require(size and entry + 4 * size <= 16 << 20)
            if "stop" in static:
                _require(static["stop"] in ("return", "branch", "window_limit", "text_end", "next_entry"))
                _require(static["stop"] != "window_limit" or size == 512)
            if "direct_calls" in static:
                terminal = static.get("stop") in ("return", "branch")
                _count(static["direct_calls"], size - int(terminal))
        label = {
            "returned": "已核验尾调用返回" if details.get("exit_kind") == "modeled_tail_call" else
                        "已核验返回指令" if details.get("verified_return") else "旧回执记录返回，缺少指令核验",
            "application_state_unavailable": "需要真实应用状态",
            "external_runtime_registration": "缺少外部方法注册服务",
            "initializer_return_unverified": "未核实正常返回",
            "objc_object_not_modeled": "对象行为未建模",
            "unsupported_system_service": "外部服务未建模",
            "initializer_budget": "达到观察上限",
            "review_dependency_missing": "缺少观察依赖",
            "unicorn_runtime_unavailable": "离线引擎验证失败",
            "unsupported_initializer": "入口类型不支持",
        }.get(stop, "执行中断" if ran else "未启动")
        entries.append(
            {
                "number": i + 1,
                **details,
                "started": ran,
                "completed": done,
                "label": label,
                "scanned": scanned,
                "fresh": row["context"] == "fresh_after_failure",
                "reads": len(row["read_indices"]),
                "targets": len(row["target_indices"]),
            }
        )
    _require(not any(ties.values()) and not target_links)
    _require(
        sum(e["started"] for e in entries) == started
        and sum(e["completed"] for e in entries) == completed
    )
    return {
        "initializer_count": count,
        "started": started,
        "completed": completed,
        "entries": entries,
    }


def _resource_view(raw: Row, view: Row, platform: str, gaps: list) -> None:
    images = _rows(raw.get("large_images", []), 48)
    names = set()
    details = []
    for item in images:
        size = _count(item["size"], 128 << 20)
        seen = _count(item["bytes_screened"], size)
        _require(platform == "ios" and item["format"] == "macho" and size > (512 << 10))
        _require(_sha(item["sha256"]) and item["member"] not in names)
        names.add(item["member"])
        _require(item["scope"] == "macho_structure_and_literal_assignments")
        full = item["status"] == "complete"
        _require(full or (item["status"] == "partial" and bool(gaps)))
        if full:
            _require(seen == size and item["encrypted"] is False and item["is_fat"] is False)
            _require(_count(item["segments"], 4096) > 0)
        if item["filetype"] == "execute" and "main_sha256" in raw:
            _require(item["sha256"] == raw["main_sha256"] or item["member"].count("/") > 2)
        links = _count(item["url_literals"], 65536)
        _count(item["wallet_assignments"], 65536)
        details.append(
            {"member": _member(item["member"]), "bytes": seen, "full": full, "links": links}
        )
    if images:
        view["large_images"] = details
    text = []
    for row in _rows(raw.get("text_resources", []), 128):
        _require(_sha(row["sha256"]) and row["format"] in ("java_properties", "reference_text"))
        _require(row["member"] not in names)
        names.add(row["member"])
        n = _count(row["bytes_read"], 512 << 10)
        fields, joins = _count(row["fields"], n), _count(row["continuations"], n)
        links = _count(row["url_count"], n)
        if row["format"] == "reference_text":
            _require(fields == joins == 0)
        text.append(
            {
                "member": _member(row["member"]),
                "format": row["format"],
                "fields": fields,
                "continuations": joins,
                "links": links,
            }
        )
    if text:
        view["text_resources"] = text


def _view(raw: Row, meta: Row) -> Row:
    platform = meta["platform"]
    sample = meta["sample_sha256"]
    _require(
        platform in ("android", "ios")
        and platform == raw["platform"]
        and _sha(sample)
        and sample == raw["sample_sha256"]
        and raw["scope"] == "offline_candidates"
        and raw["network_access"] is False
    )
    manifest = meta.get("evidence_manifest")
    if manifest is not None:
        _require(manifest["sha256"] == sample and manifest.get("status") != "input_changed")
    gaps = raw["gaps"]
    _require(isinstance(gaps, list) and len(gaps) <= 256)
    # Never echo a saved failure message. Details are in the original receipt.
    view: Row = {"schema": "upload-config/1", "status": raw["status"], "gap_count": len(gaps)}
    _resource_view(raw, view, platform, gaps)
    excluded = _count(raw.get("large_resources_excluded", 0))
    if excluded:
        view["large_resources_excluded"] = excluded
    different = {}
    if "comparison" in raw:
        comp = raw["comparison"]
        _require(_sha(comp["peer_sha256"]) and comp["comparison"] == "uncompressed_member_sha256")
        counts = {
            k: _count(comp[k])
            for k in ("equal_members", "changed_count", "only_input", "only_peer")
        }
        _require(
            counts["equal_members"] + counts["changed_count"] + counts["only_input"]
            == _count(raw["members"])
        )
        for diff in _rows(comp["changed"], 32):
            _require(
                _sha(diff["sha256"])
                and _sha(diff["peer_sha256"])
                and diff["sha256"] != diff["peer_sha256"]
            )
            different[diff["member"]] = diff["sha256"]
        _require(len(different) == min(counts["changed_count"], 32))
        view["comparison"] = counts
    observed = set()
    libraries = []
    for lib in _rows(raw.get("libraries", []), 4):
        engine = engine_view(lib)
        if lib["status"] != "observed":
            _require(lib["status"] == "incomplete" and bool(gaps))
            if "initializer_runs" not in lib:
                continue
        _require(platform == "ios" and lib["scope"] == "initializer_only" and _sha(lib["sha256"]))
        count = _count(lib["initializer_count"], 64)
        _require(count > 0 and (lib["member"], lib["sha256"]) not in observed)
        coverage = _entry_view(lib, raw, gaps, count)
        if lib["status"] == "observed":
            observed.add((lib["member"], lib["sha256"]))
        reads = []
        for read in _rows(lib["reads"], 32):
            _require(_sha(read["sha256"]))
            reads.append(
                {
                    "member": _member(read["member"]),
                    "changed_from_peer": different.get(read["member"]) == read["sha256"],
                }
            )
        libraries.append({**coverage, **engine, "reads": reads})
    view["libraries"] = libraries
    targets = [_destination(item, platform, observed) for item in _rows(raw["targets"], MAX_ROWS)]
    _require(raw["unique_ips"] == sorted({t["ip"] for t in targets if t["ip"]}))
    _require(raw["status"] == ("partial" if gaps else "hit" if targets else "no_match"))
    # Older receipts may count exclusions without marking the gap.
    if excluded and "config_size_limit" not in gaps:
        view["status"] = "partial"
        view["gap_count"] += 1
    view["targets"] = targets
    if "trace" in raw:
        _require(platform == "android")
        view["trace"] = _trace(raw["trace"], targets)
    if "vdex" in raw:
        vdex = raw["vdex"]
        _require(
            "trace" in view
            and _sha(vdex["sha256"])
            and vdex["scope"] == "original_dex_comparison_only"
        )
        dex = {d["member"] for d in _rows(raw["dex"], 30000) if _sha(d["sha256"])}
        strongest: dict[str, str] = {}
        offsets: set[int] = set()
        for m in _rows(vdex["matches"], 512):
            offset = _count(m["offset"], (256 << 20) - 112)
            _require(
                offset >= 4
                and offset not in offsets
                and m["member"] in dex
                and type(m["compact"]) is bool
                and m["match"] in ("header_only", "sha256")
                and (m["match"] != "sha256" or m["compact"] is False)
            )
            offsets.add(offset)
            if strongest.get(m["member"]) != "sha256":
                strongest[m["member"]] = m["match"]
        _require((bool(strongest) and set(strongest) == dex) or "incomplete_vdex" in gaps)
        view["vdex"] = {"matches": [{"match": kind} for kind in strongest.values()]}
    return view


def project_upload(meta: object, *, compact: bool = False) -> Row | None:
    """Drop inconsistent material rather than inferring events or network use."""
    if not isinstance(meta, dict) or "upload_config" not in meta:
        return None
    raw = meta["upload_config"]
    try:
        _require(isinstance(raw, dict) and raw.get("schema") == "upload-config/1")
        if raw["status"] == "unsupported":
            _require(raw == unsupported_memory_limit())
            view = {**raw, "gap_count": 1}
        elif raw["status"] == "failed":
            view = {
                "schema": "upload-config/1",
                "status": "failed",
                "targets": [],
                "gap_count": 1,
            }
        else:
            view = _view(raw, meta)
    except (ValueError, KeyError, TypeError, IndexError, OverflowError, AttributeError):
        view = {"schema": "upload-config/1", "status": "unverified", "targets": [], "gap_count": 1}
    return compact_upload(view) if compact else view


def compact_upload(view: Row) -> Row:
    """Only accept the allowlisted output from project_upload."""
    images = view.get("large_images", [])
    libraries = view.get("libraries", [])
    boundaries = [row["boundary"] for lib in libraries for row in lib["entries"] if "boundary" in row]
    analyzed = [b for b in boundaries if b["status"] == "analyzed"]
    arguments = [r["argument_check"] for lib in libraries for r in lib["entries"] if "argument_check" in r]
    return {
        **projection(view),
        **({"reason": view["gaps"][0]} if view["status"] == "unsupported" else {}),
        "scope": "offline_candidates",
        "gap_count": view["gap_count"],
        "large_resources_excluded": view.get("large_resources_excluded", 0),
        "large_images_checked": sum(img["full"] for img in images),
        "large_image_bytes_screened": sum(img["bytes"] for img in images),
        "initializer_count": sum(lib["initializer_count"] for lib in libraries),
        "initializers_started": sum(lib["started"] for lib in libraries),
        "initializers_completed": (
            sum(lib["completed"] for lib in libraries)
            if all(lib["completed"] is not None for lib in libraries)
            else None
        ),
        "initializers_statically_checked": sum(
            row["scanned"] for lib in libraries for row in lib["entries"]
        ),
        "initializers_return_verified": sum(
            row.get("verified_return", False) for lib in libraries for row in lib["entries"]
        ),
        "initializer_guest_methods": sum(
            row.get("methods", 0) for lib in libraries for row in lib["entries"]
        ),
        "initializer_precommit_verified_libraries": sum(lib.get("precommit_verified", False) for lib in libraries),
        "initializer_boundary_observations": sum(b["observed"] for b in boundaries),
        "initializer_arguments_verified": sum(a["verified"] for a in arguments),
        "initializer_conditions_verified": sum(a.get("condition_verified", False) for a in arguments),
        "initializer_registration_arguments_verified": sum(a.get("registration_verified", False) for a in arguments),
        "initializer_static_boundaries": len(analyzed),
        "initializer_static_after_stop_calls": sum(b["after_stop_calls"] for b in analyzed),
        "initializer_static_registrations": sum(b["registrations"] for b in analyzed),
        "roles": dict(Counter(t["role"] for t in view["targets"])),
        "request_references": sum(bool(t.get("request_reference")) for t in view["targets"]),
    }


def project_findings(items: list[Any], view: Row | None, *, serialized: bool) -> list[Any]:
    """Do not let old copies of this finding bypass the receipt checks."""
    from .integration import FINDING_ID, finding

    result = []
    replaced = False
    for item in items:
        get = item.get if isinstance(item, dict) else lambda k: getattr(item, k, None)
        if get("id") != FINDING_ID and get("analyzer") != "upload_config":
            result.append(item)
            continue
        if not replaced and view is not None:
            canonical = finding(view)
            if canonical is not None:
                if serialized:
                    # These are the only keys read by the compact finding projector.
                    result.append(
                        dict(
                            id=canonical.id,
                            severity=canonical.severity.value,
                            title=canonical.title,
                        )
                    )
                else:
                    result.append(canonical)
            replaced = True
    return result


def _is_upload_config_ref(ref: object) -> bool:
    from .integration import UPLOAD_CONFIG_EVIDENCE_SOURCE

    src = ref.get("source") if isinstance(ref, dict) else getattr(ref, "source", None)
    return isinstance(src, str) and src.strip().casefold() == UPLOAD_CONFIG_EVIDENCE_SOURCE


def _bound_upload_values(view: Row | None) -> tuple[set[str], set[str]] | None:
    if not isinstance(view, dict) or view.get("status") not in ("hit", "partial"):
        return None
    raw_targets = view.get("targets")
    if not isinstance(raw_targets, list):
        return None
    hosts: set[str] = set()
    urls: set[str] = set()
    for item in raw_targets:
        if not isinstance(item, dict):
            continue
        raw_ip = item.get("ip")
        raw_host = item.get("host")
        if isinstance(raw_ip, str) and raw_ip:
            hosts.add(raw_ip)
        elif isinstance(raw_host, str) and raw_host:
            hosts.add(raw_host.lower())
        raw_url = item.get("url")
        if isinstance(raw_url, str) and raw_url and item.get("redacted") is not True:
            urls.add(raw_url)
    return hosts, urls


def _upload_value_bound(kind: str, value: str, bound: tuple[set[str], set[str]] | None) -> bool:
    if bound is None:
        return False
    from fxapk.core import infra

    hosts, urls = bound
    norm_kind = kind.strip().lower()
    if norm_kind == "url":
        return value in urls
    if norm_kind == "domain":
        return value.strip().lower() in hosts
    if norm_kind == "ip":
        return value.strip() in hosts or infra.match_key("ip", value) in hosts
    return False


def _network_key(kind: str, value: str) -> tuple[str, str]:
    from fxapk.core import infra

    return kind, infra.match_key(kind, value) if kind in ("domain", "ip") else value


def _regrade_after_removal(
    endpoints: list[Endpoint],
    leads: list[Lead],
    meta: object,
    affected: set[tuple[str, str]],
) -> list[Lead | None]:
    from fxapk.core.leads import rebuild_after_evidence_removal, regrade_instances

    context = meta if isinstance(meta, dict) else {}
    individual = regrade_instances(endpoints, context, leads, affected)
    keys = [_network_key(lead.category.value.lower(), lead.value) for lead in leads]
    remaining = affected - {keys[i] for i in individual}
    rebuilt = rebuild_after_evidence_removal(endpoints, context, leads, remaining, only_affected=True) if remaining else []
    by_key = {_network_key(lead.category.value.lower(), lead.value): lead for lead in rebuilt}
    return [individual.get(i, by_key.get(keys[i], row)) for i, row in enumerate(leads)]


def filter_serialized_upload_report(report: dict[str, Any], view: Row | None) -> dict[str, Any]:
    """Copy-on-write strip unbound upload-config evidences from a serialized report."""
    from fxapk.core import infra

    bound = _bound_upload_values(view)
    raw_meta = report.get("meta")
    is_web = isinstance(raw_meta, dict) and raw_meta.get("platform") == "web"
    changed = False
    affected: set[tuple[str, str]] = set()
    dropped_endpoints: set[tuple[str, str]] = set()
    surviving_endpoint_keys: set[tuple[str, str]] = set()

    raw_endpoints = report.get("endpoints")
    new_endpoints: list[Any] | None = None
    if isinstance(raw_endpoints, list):
        filtered_eps: list[Any] = []
        for ep in raw_endpoints:
            if not isinstance(ep, dict):
                filtered_eps.append(ep)
                continue
            kind = str(ep.get("kind") or "").strip().lower()
            value = str(ep.get("value") or "")
            evidences = ep.get("evidences")
            if (
                isinstance(evidences, list)
                and any(_is_upload_config_ref(ev) for ev in evidences)
                and not _upload_value_bound(kind, value, bound)
            ):
                changed = True
                key = _network_key(kind, value)
                if kind in ("domain", "ip"):
                    affected.add(key)
                kept = [ev for ev in evidences if not _is_upload_config_ref(ev)]
                if not kept:
                    dropped_endpoints.add(key)
                    continue
                ep_copy = dict(ep)
                ep_copy["evidences"] = kept
                enrichment = ep.get("enrichment")
                if isinstance(enrichment, dict) and "tier" in enrichment:
                    restored = infra.recompute_endpoint_tier(kept, is_web=is_web)
                    if restored is not None:
                        ep_copy["enrichment"] = {**enrichment, "tier": restored}
                filtered_eps.append(ep_copy)
                surviving_endpoint_keys.add(key)
            else:
                filtered_eps.append(ep)
                if isinstance(evidences, list) and evidences:
                    surviving_endpoint_keys.add(_network_key(kind, value))
        if changed:
            new_endpoints = filtered_eps

    raw_leads = report.get("leads")
    new_leads: list[Any] | None = None
    leads_changed = False
    if isinstance(raw_leads, list):
        filtered_leads: list[Any] = []
        for lead in raw_leads:
            if not isinstance(lead, dict):
                filtered_leads.append(lead)
                continue
            category = str(lead.get("category") or "").strip().lower()
            value = str(lead.get("value") or "")
            refs = lead.get("source_refs")
            if (
                isinstance(refs, list)
                and any(_is_upload_config_ref(ref) for ref in refs)
                and not _upload_value_bound(category, value, bound)
            ):
                leads_changed = True
                kept_refs = [ref for ref in refs if not _is_upload_config_ref(ref)]
                key = _network_key(category, value)
                if category in ("domain", "ip"):
                    affected.add(key)
                if not kept_refs and key not in surviving_endpoint_keys:
                    continue
                filtered_leads.append({**lead, "source_refs": kept_refs})
                continue
            if (
                category in ("domain", "ip")
                and (not isinstance(refs, list) or not refs)
                and (category, infra.match_key(category, value)) in dropped_endpoints
                and (category, infra.match_key(category, value)) not in surviving_endpoint_keys
            ):
                leads_changed = True
                continue
            filtered_leads.append(lead)
        if affected and filtered_leads:
            from fxapk.core.report_io import report_from_dict
            from fxapk.report.json import _to_jsonable

            survivors = report_from_dict({
                "endpoints": new_endpoints if new_endpoints is not None else raw_endpoints,
                "leads": filtered_leads,
            })
            refreshed = iter(_regrade_after_removal(survivors.endpoints, survivors.leads, raw_meta, affected))
            updated_leads = []
            for item in filtered_leads:
                if not isinstance(item, dict):
                    updated_leads.append(item)
                    continue
                fresh = next(refreshed)
                if fresh is None:
                    leads_changed = True
                    continue
                if _network_key(fresh.category.value.lower(), fresh.value) in affected:
                    item = {**item, **_to_jsonable(replace(fresh, value=str(item.get("value") or "")))}
                    leads_changed = True
                updated_leads.append(item)
            filtered_leads = updated_leads
        if leads_changed:
            new_leads = filtered_leads

    new_meta: dict[str, Any] | None = None
    if dropped_endpoints and isinstance(raw_meta, dict):
        net_att = raw_meta.get("network_attribution")
        if isinstance(net_att, dict) and isinstance(net_att.get("endpoints"), list):
            kept_att_eps = [
                row
                for row in net_att["endpoints"]
                if not (
                    isinstance(row, dict)
                    and (
                        str(row.get("kind") or "").strip().lower(),
                        infra.match_key(
                            str(row.get("kind") or "").strip().lower(),
                            str(row.get("endpoint") or ""),
                        ),
                    )
                    in dropped_endpoints
                    and (
                        str(row.get("kind") or "").strip().lower(),
                        infra.match_key(
                            str(row.get("kind") or "").strip().lower(),
                            str(row.get("endpoint") or ""),
                        ),
                    )
                    not in surviving_endpoint_keys
                )
            ]
            if len(kept_att_eps) != len(net_att["endpoints"]):
                new_meta = {**raw_meta, "network_attribution": {**net_att, "endpoints": kept_att_eps}}

    if not changed and not leads_changed and new_meta is None:
        return report
    updated = dict(report)
    if new_endpoints is not None:
        updated["endpoints"] = new_endpoints
    if new_leads is not None:
        updated["leads"] = new_leads
    if new_meta is not None:
        updated["meta"] = new_meta
    return updated


def filter_upload_report(report: Any, view: Row | None) -> Any:
    """Copy-on-write strip unbound upload-config evidences from a Report instance."""
    from fxapk.core import infra

    bound = _bound_upload_values(view)
    raw_meta = getattr(report, "meta", None)
    is_web = isinstance(raw_meta, dict) and raw_meta.get("platform") == "web"
    leads_copy = deepcopy(report.leads)
    affected: set[tuple[str, str]] = set()
    endpoints_copy: list[Any] | None = None
    dropped_endpoints: set[tuple[str, str]] = set()
    surviving_endpoint_keys: set[tuple[str, str]] = set()

    any_ep_changed = False
    candidate_endpoints: list[Any] = []
    for ep in report.endpoints:
        kind = ep.kind.strip().lower() if isinstance(ep.kind, str) else ""
        value = ep.value if isinstance(ep.value, str) else ""
        key = _network_key(kind, value)
        evidences = list(getattr(ep, "evidences", []) or [])
        if any(_is_upload_config_ref(ev) for ev in evidences) and not _upload_value_bound(
            kind, value, bound
        ):
            any_ep_changed = True
            if kind in ("domain", "ip"):
                affected.add(key)
            kept = [ev for ev in evidences if not _is_upload_config_ref(ev)]
            if not kept:
                dropped_endpoints.add(key)
                continue
            ep_copy = deepcopy(ep)
            ep_copy.evidences = deepcopy(kept)
            if isinstance(ep_copy.enrichment, dict) and "tier" in ep_copy.enrichment:
                restored = infra.recompute_endpoint_tier(kept, is_web=is_web)
                if restored is not None:
                    ep_copy.enrichment["tier"] = restored
            candidate_endpoints.append(ep_copy)
            surviving_endpoint_keys.add(key)
        else:
            candidate_endpoints.append(ep)
            if evidences:
                surviving_endpoint_keys.add(key)
    if any_ep_changed:
        endpoints_copy = candidate_endpoints

    filtered_leads: list[Any] = []
    for lead in leads_copy:
        raw_cat = getattr(lead, "raw_category", None)
        cat_obj = getattr(lead, "category", None)
        cat_val = getattr(cat_obj, "value", None)
        cat_str = (
            raw_cat
            if isinstance(raw_cat, str) and raw_cat
            else (str(cat_val) if cat_val is not None else str(cat_obj or ""))
        ).strip().lower()
        value = lead.value if isinstance(lead.value, str) else ""
        refs = list(getattr(lead, "source_refs", []) or [])
        if any(_is_upload_config_ref(ref) for ref in refs) and not _upload_value_bound(
            cat_str, value, bound
        ):
            kept_refs = [ref for ref in refs if not _is_upload_config_ref(ref)]
            key = _network_key(cat_str, value)
            if cat_str in ("domain", "ip"):
                affected.add(key)
            if not kept_refs and key not in surviving_endpoint_keys:
                continue
            lead.source_refs = kept_refs
            filtered_leads.append(lead)
            continue
        if (
            cat_str in ("domain", "ip")
            and not refs
            and (cat_str, infra.match_key(cat_str, value)) in dropped_endpoints
            and (cat_str, infra.match_key(cat_str, value)) not in surviving_endpoint_keys
        ):
            continue
        filtered_leads.append(lead)

    if affected and filtered_leads:
        refreshed = _regrade_after_removal(candidate_endpoints, filtered_leads, raw_meta, affected)
        filtered_leads = [
            replace(fresh, value=lead.value) for lead, fresh in zip(filtered_leads, refreshed, strict=True)
            if fresh is not None
        ]
    if endpoints_copy is not None:
        return replace(report, leads=filtered_leads, endpoints=endpoints_copy)
    return replace(report, leads=filtered_leads)

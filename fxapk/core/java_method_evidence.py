"""Fail-closed projection of the distinct DEX, SIMPLE and RESTRUCTURE passes."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

Row = Mapping[str, Any]


def _check(ok: object) -> None:
    if not ok:
        raise ValueError("inconsistent_method_evidence")


def _integer(value: Any, limit: int = 1 << 32) -> int:
    _check(type(value) is int and 0 <= value <= limit)
    return value


def _sha(value: Any) -> str:
    _check(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value))
    return value


def _items(row: Row, key: str, limit: int) -> list[Row]:
    values = row[key]
    _check(isinstance(values, list) and len(values) <= limit and all(isinstance(x, Mapping) for x in values))
    return values


def _status(row: Row) -> str:
    status, reasons = row["status"], row["reason_codes"]
    _check(status in ("ok", "partial", "skipped", "failed", "timeout"))
    _check(isinstance(reasons, list) and len(reasons) <= 128 and (not reasons) == (status == "ok"))
    return status


def _process_ok(row: Row) -> bool:
    return (
        row.get("ownership_complete") is True and row.get("termination_complete") is True
        and row.get("forced_tree_kill") is False and row.get("timed_out") is False
    )


def _rendering(run: Row, mode: str, original: dict[int, Row]) -> dict:
    _check(run["mode"] == mode and _integer(run["target_count"]) == len(original))
    status, code = _status(run), run["returncode"]
    _check(type(code) is int or code is None)
    records = _items(run, "records", 64)
    scanned = _integer(run["scanned"], len(records))
    if status in ("failed", "timeout"):
        _check(not records and not scanned)
        return {"status": status, "returncode": code, "rendered": 0, "scanned": 0}
    _check(status in ("ok", "partial") and _process_ok(run))
    errors = _integer(run["producer_errors"])
    _check(code in (0, 3, 4) and (code == 3) == bool(errors) and (not code or not scanned))
    _check(code != 4 or len(records) < len(original))
    taken: set[int] = set()
    total = warn = jumped = clean = lines = 0
    for r in records:
        i = _integer(r["target_index"])
        _check(i not in taken and i in original)
        taken.add(i)
        _check(_integer(r["code_item_offset"]) == original[i]["code_item_offset"])
        _check(r["method_descriptor_sha256"] == original[i]["method_descriptor_sha256"])
        _sha(r["body_sha256"])
        size = _integer(r["body_bytes"], 131072)
        nlines = _integer(r["lines"], size)
        _check(size and nlines)
        warnings, jumps = _integer(r["warnings"], size), _integer(r["jumps"], size)
        total += size
        lines += nlines
        warn += int(warnings > 0)
        jumped += int(jumps > 0)
        clean += int(not warnings and not jumps)
    _check(total <= 2 * 1024 * 1024)
    if status == "ok":
        _check(code == 0 and not warn and scanned == len(original) and (mode != "restructure" or not jumped))
    if warn:
        _check("method_warning" in run["reason_codes"])
    if code:
        _check("producer_incomplete" in run["reason_codes"])
    return {
        "status": status, "returncode": code, "producer_errors": errors, "rendered": len(records),
        "scanned": scanned, "with_warnings": warn, "with_jumps": jumped, "lines": lines,
        "without_warning_or_jump": clean,
    }


def derived_binding(state: Row, proof: Row) -> str:
    """Cross-link the saved projections. Authenticity still requires the original bytes."""
    links = [[r["target_index"], r["control_flow"].get("binding_sha256")] for r in proof["records"]]
    payload = [proof["sample_sha256"], links, {k: v for k, v in state.items() if k != "binding_sha256"}]
    digest = hashlib.sha256()
    remaining = 262144
    for piece in json.JSONEncoder(sort_keys=True, separators=(",", ":")).iterencode(payload):
        remaining -= len(piece)
        _check(remaining >= 0)
        digest.update(piece.encode())
    return digest.hexdigest()


def _derived(state: Row, source: dict[int, Row], base: Row, flow: Row) -> dict:
    """Validate the separately translated JVM view without promoting Java recovery."""
    _check(state["scope"] == "dex2jar_jadx_java/1")
    size = _integer(state["target_count"], 64)
    _check(size == len(source) and size)
    status = _status(state)
    _check(status in ("partial", "failed", "skipped", "timeout"))
    runs = _items(state, "runs", 2)
    records = _items(state, "records", size)
    groups = _items(state, "groups", 8)
    scanned = _integer(state["scanned"], len(records))
    codes = []
    for mode, run in zip(("convert", "restructure"), runs):
        _check(set(run) == {"mode", "returncode", "timed_out", "ownership_complete",
                            "termination_complete", "forced_tree_kill"})
        _check(run["mode"] == mode)
        code = run["returncode"]
        _check(code is None or type(code) is int)
        codes.append(code)
    brief = {
        "status": status, "convert_returncode": codes[0] if codes else None,
        "returncode": codes[1] if len(codes) == 2 else None, "rendered": len(records),
        "scanned": scanned, "targets": size,
    }
    if status != "partial":
        _check(not records and not scanned and (status != "skipped" or not runs))
        return brief
    _check(codes == [0, 0] and all(_process_ok(x) for x in runs))
    _check(_integer(state["producer_errors"]) == 0 and "derived_not_original" in state["reason_codes"])
    _check(flow.get("status") in ("ok", "partial", "skipped", "failed"))
    _check(base["status"] == "partial")
    original = {_integer(r["target_index"]) for r in base["records"]}
    dex = {r["dex_ordinal"]: r["dex_sha256"] for r in source.values()}
    archives: dict[int, str] = {}
    class_counts: dict[int, int] = {}
    for g in groups:
        ordinal = _integer(g["dex_ordinal"], 31)
        _check(ordinal not in archives and g["dex_sha256"] == dex[ordinal])
        archives[ordinal] = _sha(g["jar_sha256"])
        class_counts[ordinal] = _integer(g["class_count"], size)
        _check(0 < class_counts[ordinal] <= sum(t["dex_ordinal"] == ordinal for t in source.values()))
    _check(archives.keys() == dex.keys() and len(set(archives.values())) == len(archives))
    classes: dict[str, int] = {}
    seen: set[int] = set()
    total = warn = jumped = syntax = compatible = used = additional = 0
    details = []
    for r in records:
        i = _integer(r["target_index"])
        _check(i not in seen and i in source)
        seen.add(i)
        prior = source[i]
        ordinal = _integer(r["dex_ordinal"], 31)
        _check(ordinal == prior["dex_ordinal"] and r["jar_sha256"] == archives[ordinal])
        _check(_integer(r["code_item_offset"]) == prior["code_item_offset"])
        _check(all(r[k] == prior[k] for k in ("method_descriptor_sha256", "dex_sha256")))
        _check(classes.setdefault(_sha(r["class_sha256"]), ordinal) == ordinal)
        _sha(r["body_sha256"])
        n = _integer(r["body_bytes"], 131072)
        _check(n >= 3 and 0 < _integer(r["lines"], n) <= n)
        total += n
        _check(total <= 2097152 and type(r["scanned"]) is bool)
        for k in ("parse_errors", "tries", "catches", "throws", "finally_blocks", "empty_finally",
                  "warnings", "jumps"):
            _integer(r[k], n)
        _check(r["empty_finally"] <= r["finally_blocks"] <= r["tries"])
        _check(9 * r["warnings"] <= n and 5 * r["jumps"] <= n)
        c = prior["control_flow"]
        valid = c["status"] == "ok" and not r["parse_errors"] and not r["finally_blocks"]
        if valid:
            handlers = c["graph"]["handlers"]
            valid = (r["catches"] == len(handlers)
                     and r["tries"] == len({(h["start"], h["end"]) for h in handlers}))
        _check(not r["scanned"] or valid)
        _check(valid or "derived_scan_not_eligible" in state["reason_codes"])
        _check(not valid or r["scanned"] or "method_scan_failed" in state["reason_codes"])
        used += int(r["scanned"])
        compatible += int(valid)
        syntax += int(not r["parse_errors"])
        warn += int(bool(r["warnings"]))
        jumped += int(bool(r["jumps"]))
        additional += int(i not in original)
        details.append({k: r[k] for k in ("target_index", "scanned", "warnings", "jumps", "parse_errors",
                                           "tries", "catches", "throws", "finally_blocks", "empty_finally")})
    for ordinal, count in class_counts.items():
        present = sum(v == ordinal for v in classes.values())
        missing = sum(t["dex_ordinal"] == ordinal and i not in seen for i, t in source.items())
        _check(present <= count <= present + missing)
    _check((compatible < len(records)) == ("derived_scan_not_eligible" in state["reason_codes"]))
    _check((compatible > used) == ("method_scan_failed" in state["reason_codes"]))
    _check(scanned == used)
    _check((len(records) < size) == ("missing_method_body" in state["reason_codes"]))
    _check(bool(warn) == ("method_warning" in state["reason_codes"]))
    _check(bool(jumped) == ("unstructured_jumps" in state["reason_codes"]))
    _check((syntax < len(records)) == ("syntax_error" in state["reason_codes"]))
    brief.update(
        syntax_accepted=syntax, structurally_eligible=compatible, with_warnings=warn, with_jumps=jumped,
        newly_rendered=additional, methods_detail=details,
    )
    return brief


def verified_methods(extra: Row, n: dict[str, int], sample: object = None) -> dict:
    """Validate internal consistency only. The independent audit re-reads code bytes."""
    out: dict[str, Any] = {}
    # DEX review is permitted only after a clean fallback process, including
    # when that process matched zero stubs. Older logs may omit both fields.
    if "dex_review" in extra or n["matched_methods"] or extra.get("status") == "ok":
        producer = extra["run"]
        _check(isinstance(producer, Mapping))
        _check(_integer(producer.get("producer_error_count", 0)) == 0)
        _check(producer.get("reason_codes", []) == [])
    if "dex_review" not in extra:
        _check(not {"method_review", "dex_matched_methods", "dex_instruction_count"}.intersection(extra))
        _check(_integer(extra.get("remaining_unverified_methods", n["unresolved_methods"])) == n["unresolved_methods"])
        return out
    proof = extra["dex_review"]
    _check(isinstance(proof, Mapping))
    job = extra["run"]
    _check(isinstance(job, Mapping) and _process_ok(job) and job.get("status") == "ok")
    _check(type(job["returncode"]) is int and job["returncode"] == 0)
    _check(type(extra["returncode"]) is int and extra["returncode"] == 0)
    _check(extra["status"] in ("partial", "ok"))
    status = _status(proof)
    files = _integer(proof["dex_files"], 32)
    targets = _integer(proof["targets"], n["target_methods"])
    volume = _integer(proof["bytes_scanned"], 128 * 1024 * 1024)
    _check(volume <= files * 32 * 1024 * 1024)
    records = _items(proof, "records", 256)
    flow_present = "flow_version" in proof or any("control_flow" in r for r in records)
    if "sample_sha256" in proof or (records and flow_present):
        _check(_sha(proof["sample_sha256"]) == _sha(sample))
    _check(len(records) <= targets and len(records) == _integer(proof["verified_methods"]))
    _check(status in ("ok", "partial") or not records)
    if status == "ok":
        _check(targets and len(records) == targets)
    if records:
        _check(targets <= 256)
    minimum = [112] * files
    by_index: dict[int, Row] = {}
    descriptors: set[str] = set()
    members: dict[int, str] = {}
    ranges: list[tuple[str, int, int]] = []
    total = overlap = insns = additional = 0
    for row in records:
        i = _integer(row["target_index"], n["target_methods"] - 1)
        _check(i not in by_index)
        by_index[i] = row
        h = _sha(row["method_descriptor_sha256"])
        _check(h not in descriptors)
        descriptors.add(h)
        _sha(row["insns_sha256"])
        ordinal = _integer(row["dex_ordinal"], files - 1)
        dex = _sha(row["dex_sha256"])
        _check(members.setdefault(ordinal, dex) == dex)
        offset = _integer(row["code_item_offset"], volume)
        start = _integer(row["insns_offset"], volume)
        length = _integer(row["insns_bytes"], 524288)
        cnt = _integer(row["instruction_count"], length // 2)
        _check(112 <= offset and not offset % 4 and start == offset + 16 and not length % 2)
        _check(cnt and start + length <= min(volume, 32 * 1024 * 1024))
        minimum[ordinal] = max(minimum[ordinal], start + length)
        ranges.append((dex, offset, start + length))
        both = row["also_in_fallback"]
        _check(type(both) is bool)
        total += length
        insns += cnt
        overlap += int(both)
        if not both:
            additional += cnt
    # Relabelling a byte-identical DEX with a second ordinal cannot supply
    # independent methods. The producer also rejects duplicate class owners.
    _check(len(set(members.values())) == len(members))
    _check(sum(minimum) <= volume)
    ranges.sort()
    _check(all(a[0] != b[0] or a[2] <= b[1] for a, b in zip(ranges, ranges[1:])))
    _check(total <= min(volume, 8 * 1024 * 1024))
    _check(overlap == _integer(proof["overlap_methods"], n["matched_methods"]))
    _check(insns == _integer(proof["instruction_count"]))
    _check(additional == _integer(extra["dex_instruction_count"]))
    added = _integer(extra["dex_matched_methods"], n["unresolved_methods"])
    remaining = _integer(extra["remaining_unverified_methods"], n["unresolved_methods"])
    _check(added == len(records) - overlap and remaining + added == n["unresolved_methods"])
    out.update(
        dex_review_status=status, dex_verified_methods=len(records), dex_instruction_count=insns,
        dex_overlap=overlap, dex_additional=added, dex_additional_instructions=additional,
        remaining_unverified_methods=remaining,
    )
    if flow_present:
        from .dex_flow import project

        try:
            out["control_flow"] = project(records, targets, proof.get("flow_version"))
        except (ImportError, RecursionError, TypeError, ValueError, OverflowError, IndexError, KeyError):
            out["control_flow"] = {"status": "unverified"}
    if "method_review" in extra:
        check = extra["method_review"]
        _check(isinstance(check, Mapping) and check["scope"] == "dex_bound_jadx_api/1")
        _check(len(records) and len(records) == _integer(check["target_count"]))
        detail = _status(check)
        runs = _items(check, "runs", 2)
        _check(detail != "skipped" or not runs)
        _check(detail not in ("ok", "partial") or runs)
        _check(not runs or len(records) <= 64)
        _check(detail != "ok" or len(runs) == 2 and all(r["status"] == "ok" for r in runs))
        _check(len(runs) < 2 or runs[0]["status"] in ("ok", "partial"))
        out["focused_status"] = detail
        for mode, run in zip(("simple", "restructure"), runs):
            out[mode] = _rendering(run, mode, by_index)
        if "derived" in check:
            try:
                _check(len(runs) == 2 and isinstance(check["derived"], Mapping))
                _check(detail == runs[1]["status"] == "partial")
                derived_view = _derived(check["derived"], by_index, runs[1], out["control_flow"])
                if check["derived"]["status"] == "partial":
                    _check(_sha(check["derived"]["binding_sha256"]) == derived_binding(check["derived"], proof))
                out["derived"] = derived_view
            except (TypeError, ValueError, KeyError, IndexError, OverflowError, RecursionError, AttributeError):
                out["derived"] = {"status": "unverified"}
    return out

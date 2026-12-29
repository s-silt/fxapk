"""Control flow is verified separately from decompiler output and process success."""
from __future__ import annotations

import hashlib
import struct
from copy import deepcopy

import pytest

from fxapk.core import dex_flow as flow
from fxapk.core.java_method_evidence import derived_binding
from fxapk.core.models import Report
from fxapk.core.visibility import java_recovery_summary
from fxapk.report.digest import build_digest
from fxapk.report.html import render_to_string
from tests.test_jadx_focused import _proof
from tests.test_jadx_method_proof import _observe


def _make(words=(0x12, 0x0F), tries=(), table=b"", budget=None, pos=128, index=0, overlap=False):
    raw = struct.pack(f"<{len(words)}H", *words)
    buf = bytearray(pos + 16)
    struct.pack_into("<II", buf, 64, 1, 112)
    struct.pack_into("<HHHHII", buf, pos, 3, 2, 0, len(tries), 0, len(words))
    buf.extend(raw)
    if tries and len(words) % 2:
        buf.extend(b"\0\0")
    for t in tries:
        buf.extend(struct.pack("<IHH", *t))
    buf.extend(table)
    row = {
        "target_index": index, "dex_ordinal": 0, "also_in_fallback": overlap, "dex_sha256": "f" * 64,
        "method_descriptor_sha256": hashlib.sha256(f"m{index}".encode()).hexdigest(),
        "insns_sha256": hashlib.sha256(raw).hexdigest(), "code_item_offset": pos,
        "insns_offset": pos + 16, "insns_bytes": len(raw), "instruction_count": 0,
    }
    try:
        row["instruction_count"] = sum(not i["payload"] for i in flow._decode(raw))
    except (ValueError, struct.error):
        row["instruction_count"] = 1
    row["control_flow"] = flow.restore(
        bytes(buf), ("Lexample/Failure;",), row, budget if budget is not None else [flow.MAX_TOTAL_UNITS],
    )
    return row


def _verified(row):
    result = row["control_flow"]
    assert result["status"] == "ok"
    assert flow.project([row], 1, flow.VERSION)["status"] == "ok"
    return result["graph"]


def _meta():
    m = _proof()
    proof = m["jadx_receipt"]["supplement"]["dex_review"]
    proof["flow_version"] = flow.VERSION
    proof["sample_sha256"] = m["sample_sha256"] = "d" * 64
    for n, record in enumerate(proof["records"]):
        record.update(_make(pos=record["code_item_offset"], index=n, overlap=n == 0))
    return m


def test_real_dex_path_binds_graph_to_original_dex_and_preserves_status(tmp_path):
    summary, _ = _observe(tmp_path)
    raw = summary["dex_review"]
    assert raw["flow_version"] == flow.VERSION
    graph = _verified(raw["records"][0])
    assert graph["blocks"] == [{"start": 0, "end": 2, "next": []}]
    assert graph["instructions"]["0"]["op"] == "const/4"
    assert graph["instructions"]["1"]["op"] == "return"
    assert summary["matched_methods"] == 0 and summary["unresolved_methods"] == 1


def test_try_end_is_not_extended_to_end_of_basic_block():
    row = _make((0x12, 0x12, 0x0F, 0x0D, 0x27), [(0, 1, 1)], b"\1\0\3")
    g = _verified(row)
    assert [b["start"] for b in g["blocks"]] == [0, 3]
    assert [b["start"] for b in g["scope_blocks"]] == [0, 1, 3]
    assert g["instructions"]["0"]["protected_by"] == [3]
    assert g["instructions"]["1"]["protected_by"] == []
    assert g["handlers"] == [{"start": 0, "end": 1, "handler": 3, "type_sha256": None}]


def test_signed_leb_for_typed_handler_with_catch_all():
    row = _make((0x12, 0x0F, 0x0D, 0x27, 0x0D, 0x27), [(0, 1, 1)], b"\1\x7f\0\2\4")
    g = _verified(row)
    assert g["instructions"]["0"]["protected_by"] == [2, 4]
    assert g["handlers"][0]["type_sha256"] == hashlib.sha256(b"Lexample/Failure;").hexdigest()
    assert flow.project([row], 1, flow.VERSION)["try_ranges"] == 1


@pytest.mark.parametrize("words,expected", [
    ((0x38, 3, 0x0E, 0x0E), [2, 3]), ((0x0228, 0x0E, 0x0E), [2]),
    ((0x29, 3, 0x0E, 0x0E), [3]), ((0x2A, 0, 0), [0]),
    ((0x2B, 4, 0, 0x0E, 0x100, 1, 0, 0, 3, 0), [3]),
    ((0x2C, 4, 0, 0x0E, 0x200, 1, 7, 0, 3, 0), [3]),
    ((0x26, 4, 0, 0x0E, 0x300, 1, 1, 0, 1), []),
])
def test_jump_targets_and_non_executable_payloads(words, expected):
    g = _verified(_make(words))
    assert g["blocks"][0]["next"] == expected
    assert all(int(i) < 4 for i in g["instructions"])


@pytest.mark.parametrize("words", [
    (0x28,), (0x29, 0), (0x38, 0, 0x0E), (0x38, 1, 0x0E), (0x38, 99, 0x0E), (0x0D, 0x0E),
    (0x0128, 0, 0x200, 0), (0x26, 4, 0, 0, 0x300, 1, 1, 0, 1),
    (0x2C, 4, 0, 0x0E, 0x200, 1, 0, 0, 4, 0), (0x26, 4, 0, 0x0E, 0x100, 0, 0, 0),
    (0x2C, 4, 0, 0x0E, 0x200, 2, 2, 0, 1, 0, 3, 0, 3, 0), (0x12,),
])
def test_invalid_control_edges_do_not_count(words):
    row = _make(words)
    assert row["control_flow"] == {"status": "failed", "reason": "control_flow_invalid"}
    assert flow.project([row], 1, flow.VERSION)["methods"] == 0


@pytest.mark.parametrize("tries,table", [
    ([(0, 0, 1)], b"\1\0\2"), ([(0, 6, 1)], b"\1\0\2"),
    ([(0, 2, 1), (1, 1, 1)], b"\1\0\2"), ([(0, 1, 2)], b"\1\0\2"),
    ([(0, 1, 1)], b"\1\0\7"), ([(0, 1, 1)], b"\1\1\2\2"),
    ([(0, 1, 1)], b"\1\x80"), ([(0, 1, 1)], b"\1\x80\x80\x80\x80\x80"),
    ([(0, 1, 1)], b"\1\2\0\2\0\2"), ([(0, 1, 1)], b"\1\0"),
])
def test_invalid_exception_metadata_is_rejected(tries, table):
    r = _make((0x12, 0x0E, 0x0D, 0x27), tries, table)
    assert r["control_flow"]["status"] == "failed"


def test_bounded_coverage_preserves_skips_and_missing_methods():
    budget = [2]
    a = _make(budget=budget)
    b = _make(budget=budget, pos=160, index=1)
    summary = flow.project([a, b], 3, flow.VERSION)
    assert summary["status"] == "partial"
    assert (summary["methods"], summary["skipped"], summary["unbound"]) == (1, 1, 1)
    assert flow.project([], 0, flow.VERSION)["status"] == "skipped"


@pytest.mark.parametrize("alter", ["block", "protection", "op", "bool", "length", "bind", "offset",
                                    "handler", "version", "forged", "nested", "missing"])
def test_reloading_inconsistent_graph_preserves_decompiler_failure(alter):
    m = _meta()
    proof = m["jadx_receipt"]["supplement"]["dex_review"]
    r = proof["records"][0]
    res = r["control_flow"]
    g = res["graph"]
    if alter == "block":
        g["blocks"][0]["next"] = [1]
    elif alter == "protection":
        g["scope_blocks"][0]["protected_by"] = [1]
    elif alter == "op":
        g["instructions"]["0"]["op"] = "return"
    elif alter == "bool":
        g["blocks"][0]["start"] = False
    elif alter == "length":
        g["items"][0]["size"] = 4
    elif alter == "bind":
        res["binding_sha256"] = "0" * 64
    elif alter == "offset":
        g["items"][0]["pc"] = 1
    elif alter == "handler":
        g["handlers"].append({"start": 0, "end": 1, "handler": 0, "type_sha256": None})
    elif alter == "version":
        proof.pop("flow_version")
    elif alter == "forged":
        g["blocks"][0]["end"] = 1
        res["binding_sha256"] = flow._binding(r, g)
    elif alter == "nested":
        g["instructions"]["0"]["to"] = [g]
    else:
        r.pop("control_flow")
    s = java_recovery_summary(m)
    assert s and s["first_returncode"] == 1 and s["status"] == "partial"
    assert s["control_flow"] == {"status": "unverified"}


def test_flow_is_visible_in_both_digest_and_html_and_never_overwrites_returncode():
    m = _meta()
    previous = deepcopy(m)
    r = build_digest({"meta": m})["visibility"]["java_recovery"]
    assert r["first_returncode"] == 1 and r["restructure"]["returncode"] == 3
    assert r["control_flow"]["blocks"] == 4
    html = render_to_string(Report("org.example.test", m, [], [], [], []))
    assert 'id="dex-control-flow"' in html and "4 个基本块" in html and "分支去向" in html
    assert m == previous

def test_overlap_and_ordinal_are_bound_even_after_recount():
    row = _make()
    row["also_in_fallback"] = True
    with pytest.raises(ValueError):
        flow.project([row], 1, flow.VERSION)


def test_short_exception_extent_cannot_cover_an_entire_handler_list():
    r = _make((0x12, 0x0F, 0x0D, 0x27), [(0, 1, 1)], b"\1\0\2")
    result = r["control_flow"]
    g = result["graph"]
    g["code_end"] = r["insns_offset"] + r["insns_bytes"] + 1
    result["binding_sha256"] = flow._binding(r, g)
    with pytest.raises(ValueError):
        flow.project([r], 1, flow.VERSION)


def test_volume_cannot_reuse_bytes_from_another_dex():
    m = _meta()
    d = m["jadx_receipt"]["supplement"]["dex_review"]
    d.update(dex_files=2, bytes_scanned=320)
    d["records"][-1].update(dex_ordinal=1, dex_sha256="d" * 64)
    assert java_recovery_summary(m) == {"status": "unverified"}


def _derived_meta():
    m = _meta()
    s = m["jadx_receipt"]["supplement"]
    source = s["dex_review"]["records"]
    group = {"dex_ordinal": 0, "dex_sha256": "f" * 64, "jar_sha256": "a" * 64, "class_count": 1}
    runs = [dict(mode=label, returncode=0, forced_tree_kill=False, timed_out=False,
                 ownership_complete=True, termination_complete=True) for label in ("convert", "restructure")]
    rows = []
    for r in source:
        row = {k: r[k] for k in ("target_index", "code_item_offset", "method_descriptor_sha256",
                                "dex_ordinal", "dex_sha256")}
        row.update(jar_sha256="a" * 64, class_sha256="b" * 64, body_sha256="c" * 64, body_bytes=64,
                   lines=2, warnings=0, jumps=0, parse_errors=0, tries=0, catches=0, throws=0, finally_blocks=0,
                   empty_finally=0, scanned=True)
        rows.append(row)
    s["method_review"]["derived"] = dict(
        scope="dex2jar_jadx_java/1", target_count=len(source), producer_errors=0, status="partial",
        groups=[group], runs=runs, records=rows, scanned=len(rows), reason_codes=["derived_not_original"],
    )
    d = s["method_review"]["derived"]
    d["binding_sha256"] = derived_binding(d, s["dex_review"])
    return m


def test_derived_is_separate_from_original_failure_in_report():
    m = _derived_meta()
    summary = build_digest({"meta": m})["visibility"]["java_recovery"]
    result = summary["derived"]
    assert result["rendered"] == result["newly_rendered"] == result["scanned"] == result["syntax_accepted"] == 4
    assert result["returncode"] == 0 and result["status"] == "partial"
    assert summary["restructure"]["returncode"] == 3
    html = render_to_string(Report("org.example.test", m, [], [], [], []))
    assert "jadx-derived-review" in html and "实际扫描 4 份" in html and "结构化尝试退出码为 3" in html


@pytest.mark.parametrize("section,key,value", [
    ("runs", "returncode", 1), ("runs", "timed_out", True), ("runs", "forced_tree_kill", True),
    ("runs", "ownership_complete", False), ("runs", "termination_complete", False),
    ("groups", "class_count", 0), ("groups", "dex_sha256", "b" * 64),
    ("records", "jar_sha256", "0" * 64), ("records", "method_descriptor_sha256", "1" * 64),
    ("records", "parse_errors", 1), ("records", "target_index", 1), ("records", "catches", 1),
    ("records", "tries", 1), ("records", "code_item_offset", 0), ("records", "scanned", False),
    ("records", "finally_blocks", 1), ("records", "warnings", 1), ("records", "jumps", 1),
])
def test_forged_derived_evidence_cannot_hide_or_promote_raw_result(section, key, value):
    m = _derived_meta()
    s = m["jadx_receipt"]["supplement"]
    d = s["method_review"]["derived"]
    d[section][0][key] = value
    d["binding_sha256"] = derived_binding(d, s["dex_review"])
    summary = java_recovery_summary(m)
    assert summary is not None
    assert summary["derived"] == {"status": "unverified"}
    assert summary["control_flow"]["methods"] == 4 and summary["restructure"]["returncode"] == 3


def test_same_dex_other_outer_package_does_not_reuse_flow():
    m = _derived_meta()
    m["sample_sha256"] = "0" * 64
    assert java_recovery_summary(m) == {"status": "unverified"}
    s = m["jadx_receipt"]["supplement"]
    del s["method_review"]["derived"]
    del s["dex_review"]["flow_version"]
    for r in s["dex_review"]["records"]:
        del r["control_flow"]
    assert java_recovery_summary(m) == {"status": "unverified"}


@pytest.mark.parametrize("change", ["body", "classes", "derived_scan_not_eligible", "method_scan_failed"])
def test_inconsistent_derived_group_or_receipt_is_rejected(change):
    m = _derived_meta()
    s = m["jadx_receipt"]["supplement"]
    d = s["method_review"]["derived"]
    if change == "body":
        d["records"][0]["body_sha256"] = "0" * 64
    else:
        if change == "classes":
            d["groups"][0]["class_count"] = 2
        else:
            d["reason_codes"].append(change)
        d["binding_sha256"] = derived_binding(d, s["dex_review"])
    summary = java_recovery_summary(m)
    assert summary is not None and summary["derived"] == {"status": "unverified"}

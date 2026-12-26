"""DEX static deobfuscation: long-method coverage, candidate caps, deadline degradation and gap reporting.

Functional assertions pin the deobfuscator clock (``frozen_clock``) and run on production defaults;
the wall-clock behaviour is driven by explicit fake clocks; ``test_real_clock_*`` keep a real-time
acceptance check on the default 250 ms budget.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest

from fxapk.analyzers import admin_panel
from fxapk.core import dex_string_deobf, visibility as V
from fxapk.core.apk import _merge_deobf_records, _run_dex_string_deobf, load_apk
from fxapk.core.dex_records import DecodeLimits
from fxapk.core.dex_string_deobf import METHOD_COUNT_KEYS, DeobfBudget, deobfuscate_dex_bytes, merge_deobf_stats
from fxapk.core.models import AnalysisConfig
from fxapk.core.pipeline import run as run_pipeline
from fxapk.core.snapshot import build_snapshot
from fxapk.report.html import render_to_string
from tests.test_codex_dex_elf_fixes import (
    _append_fill_payload,
    _op_add_lit8,
    _op_aget_byte,
    _op_aput_byte,
    _op_if_lt,
    _op_xor_int,
    frozen_clock,
)
from tests.test_dex_string_deobf import (
    _ClassSpec,
    _MethodSpec,
    _MiniDexBuilder,
    _minimal_axml,
    _op_const4,
    _op_const16,
    _op_fill_array_data,
    _op_new_array,
    _xor_bytes,
)

_SECRET = "https://eqord.example.test/ok"


def _loop_words(bt: int, count: int, secret: str = _SECRET) -> list[int]:
    """``count`` independent ``out[i] = key[i] ^ enc[i]`` loops into fresh arrays (one candidate each)."""
    raw = secret.encode("utf-8")
    key = bytes((i * 13 + 7) & 0xFF for i in range(len(raw)))
    enc = _xor_bytes(raw, key)
    w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, bt)]
    fp0 = len(w)
    w.extend([*_op_fill_array_data(0, 0), *_op_new_array(4, 1, bt)])
    fp1 = len(w)
    w.extend(_op_fill_array_data(4, 0))
    for _ in range(count):
        w.extend([*_op_new_array(6, 1, bt), _op_const4(2, 0)])
        lpc = len(w)
        w.extend([*_op_aget_byte(3, 0, 2), *_op_aget_byte(5, 4, 2), *_op_xor_int(3, 5, 3)])
        w.extend([*_op_aput_byte(3, 6, 2), *_op_add_lit8(2, 2, 1)])
        w.extend(_op_if_lt(2, 1, lpc - len(w)))
    w.append(0x000E)
    _append_fill_payload(w, fp0, 0, enc)
    _append_fill_payload(w, fp1, 4, key)
    return w


def _dex(methods: list[tuple[str, int | None, str]], cls: str = "Lcom/example/obf/Long;") -> tuple[bytes, list[int]]:
    """One class; each method is ``(name, loop_count, secret)`` or ``(name, None, "")`` = ``n``-unit nop padding.

    For padding entries the loop count slot carries no meaning; ``secret`` must be "" and the unit count
    is taken from the name suffix ``pad<N>``.
    """
    b = _MiniDexBuilder()
    b.add_type("[B")
    spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, name, (), "V", 0x0009, 8, 0, 0) for name, _, _ in methods])
    b.add_class(spec)
    _s, t_idx, _p, _f, _m = b.finalize_indices()
    sizes = []
    for i, (name, count, secret) in enumerate(methods):
        words = [0x0000] * (int(name.removeprefix("pad")) - 1) + [0x000E] if count is None else _loop_words(t_idx["[B"], count, secret)
        spec.methods[i].words = words
        sizes.append(len(words))
    return b.build(), sizes


def _gaps(stats: dict[str, Any]) -> dict[str, dict[str, int]]:
    return stats["coverage_gaps"]


def _counts(stats: dict[str, Any], prefix: str = "") -> tuple[int, ...]:
    """(attempted, completed, skipped, interrupted, not_reached); asserts the outcomes partition attempted."""
    out = tuple(stats[prefix + key] for key in METHOD_COUNT_KEYS)
    assert out[0] == sum(out[1:]), out
    return out


def test_default_budget_recovers_all_64_candidates_of_a_1013_unit_method(monkeypatch: pytest.MonkeyPatch) -> None:
    raw, sizes = _dex([("m", 64, _SECRET)])
    assert sizes == [1013]
    frozen_clock(monkeypatch)
    recs, stats = deobfuscate_dex_bytes(raw)
    assert len(recs) == 64
    assert {r.value for r in recs} == {_SECRET}
    assert len({r.locator["code_offset"] for r in recs}) == 64
    assert stats["budget_exhausted"] is False
    assert _gaps(stats) == {}
    assert _counts(stats) == (1, 1, 0, 0, 0)


def test_65th_candidate_trips_the_cap_and_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    raw, _ = _dex([("m", 65, _SECRET)])
    frozen_clock(monkeypatch)
    recs, stats = deobfuscate_dex_bytes(raw)
    assert len(recs) == 64
    assert stats["budget_exhausted"] is True
    assert _gaps(stats) == {"methods": {"inline_candidate_cap": 1}}


@pytest.mark.parametrize(("limit", "recovered", "gaps"), [
    (1013, 64, {}),
    (1012, 0, {"methods": {"code_units_over_limit": 1}}),
])
def test_code_unit_limit_boundary_is_counted_not_silent(
    monkeypatch: pytest.MonkeyPatch, limit: int, recovered: int, gaps: dict[str, dict[str, int]],
) -> None:
    raw, _ = _dex([("m", 64, _SECRET)])
    frozen_clock(monkeypatch)
    budget = DeobfBudget(max_code_units=limit)
    recs, stats = deobfuscate_dex_bytes(raw, budget=budget)
    assert len(recs) == recovered
    assert _gaps(stats) == gaps
    assert stats["budget_exhausted"] is bool(gaps)
    assert stats["largest_skipped_code_units"] == (0 if not gaps else 1013)
    assert budget.largest_skipped_code_units == stats["largest_skipped_code_units"]
    assert _counts(stats) == ((1, 0, 1, 0, 0) if gaps else (1, 1, 0, 0, 0))


@pytest.mark.parametrize(("units", "skipped"), [(65536, False), (65537, True)])
def test_default_code_unit_limit_boundary(monkeypatch: pytest.MonkeyPatch, units: int, skipped: bool) -> None:
    raw, sizes = _dex([(f"pad{units}", None, ""), ("m", 4, _SECRET)])
    assert sizes[0] == units
    frozen_clock(monkeypatch)
    recs, stats = deobfuscate_dex_bytes(raw)
    assert len(recs) == 4
    assert _gaps(stats) == ({"methods": {"code_units_over_limit": 1}} if skipped else {})
    assert stats["largest_skipped_code_units"] == (units if skipped else 0)
    assert _counts(stats) == ((2, 1, 1, 0, 0) if skipped else (2, 2, 0, 0, 0))


def test_deadline_inside_a_method_keeps_earlier_records_and_counts_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    first, second = "https://first.example.test/a", "https://second.example.test/b"
    raw, _ = _dex([("a1", 3, first), ("b2", 3, second)])
    clock = {"t": 1000.0}
    real_cxor = dex_string_deobf._cxor

    def cxor_then_expire(data: bytes | bytearray, key: bytes, cap: int) -> bytes:
        out = real_cxor(data, key, cap)
        clock["t"] = 2000.0
        return out

    monkeypatch.setattr(dex_string_deobf, "_now", lambda: clock["t"])
    monkeypatch.setattr(dex_string_deobf, "_cxor", cxor_then_expire)
    budget = DeobfBudget()
    recs, stats = deobfuscate_dex_bytes(raw, budget=budget)
    assert [r.value for r in recs] == [first]
    assert stats["budget_exhausted"] is True
    assert _gaps(stats) == {"methods": {"wall_clock": 2}, "budget": {"wall_clock": 1}}
    assert budget.gaps == _gaps(stats)
    assert _counts(stats) == (2, 0, 0, 1, 1)


def test_expired_budget_skips_next_dex_with_explicit_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    raw, _ = _dex([("m", 2, _SECRET)])
    frozen_clock(monkeypatch)
    budget = DeobfBudget(max_wall_sec=0.0)
    recs, stats = deobfuscate_dex_bytes(raw, budget=budget)
    assert recs == ()
    assert _gaps(stats) == {"dex": {"wall_clock": 1}}


def test_multi_dex_shares_the_budget_and_reports_per_call_deltas(monkeypatch: pytest.MonkeyPatch) -> None:
    raw1, _ = _dex([("pad66000", None, ""), ("m", 64, _SECRET)], cls="Lcom/example/obf/One;")
    raw2, _ = _dex([("pad70000", None, ""), ("m", 2, _SECRET)], cls="Lcom/example/obf/Two;")
    raw3, _ = _dex([("m", 1, _SECRET)], cls="Lcom/example/obf/Three;")
    frozen_clock(monkeypatch)
    budget = DeobfBudget(max_methods=4)
    recs1, st1 = deobfuscate_dex_bytes(raw1, dex_name="classes.dex", budget=budget)
    recs2, st2 = deobfuscate_dex_bytes(raw2, dex_name="classes2.dex", budget=budget)
    recs3, st3 = deobfuscate_dex_bytes(raw3, dex_name="classes3.dex", budget=budget)
    assert (len(recs1), len(recs2), len(recs3)) == (64, 2, 0)
    over = {"methods": {"code_units_over_limit": 1}}
    assert (_gaps(st1), _gaps(st2), _gaps(st3)) == (over, over, {"dex": {"method_cap": 1}})
    assert (_counts(st1), _counts(st2), _counts(st3)) == ((2, 1, 1, 0, 0), (2, 1, 1, 0, 0), (0, 0, 0, 0, 0))
    assert budget.methods_attempted == 4
    assert (st1["largest_skipped_code_units"], st2["largest_skipped_code_units"]) == (66000, 70000)
    assert budget.gaps == {"methods": {"code_units_over_limit": 2}, "dex": {"method_cap": 1}}
    acc: dict[str, Any] = {}
    for st in (st1, st2, st3):
        merge_deobf_stats(acc, st)
    assert acc["coverage_gaps"] == budget.gaps
    assert _counts(acc) == (4, 2, 2, 0, 0)
    assert acc["largest_skipped_code_units"] == 70000
    assert acc["budget_exhausted"] is True


def test_scan_work_grows_linearly_with_method_length(monkeypatch: pytest.MonkeyPatch) -> None:
    """Register-reference checks per method stay linear in its length (they were quadratic)."""
    frozen_clock(monkeypatch)
    calls = {"n": 0}
    real_refs, real_refs_any = dex_string_deobf._refs, dex_string_deobf._refs_any

    def count_refs(rv: Any, oid: int) -> bool:
        calls["n"] += 1
        return real_refs(rv, oid)

    def count_refs_any(rv: Any, oids: set[int]) -> bool:
        calls["n"] += 1
        return real_refs_any(rv, oids)

    monkeypatch.setattr(dex_string_deobf, "_refs", count_refs)
    monkeypatch.setattr(dex_string_deobf, "_refs_any", count_refs_any)
    work = {}
    for count in (64, 1024):
        raw, _ = _dex([("m", count, _SECRET)])
        calls["n"] = 0
        recs, stats = deobfuscate_dex_bytes(raw)
        assert len(recs) == 64
        assert _gaps(stats) == ({} if count == 64 else {"methods": {"inline_candidate_cap": 1}})
        work[count] = calls["n"]
    assert work[1024] <= work[64] * 16 * 1.25, work


def test_real_clock_default_budget_recovers_the_64_candidate_sample() -> None:
    raw, _ = _dex([("m", 64, _SECRET)])
    recs, stats = deobfuscate_dex_bytes(raw)
    assert len(recs) == 64
    assert stats["budget_exhausted"] is False
    assert _gaps(stats) == {}


def test_internal_error_is_a_counted_gap_not_a_clean_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(dex_string_deobf, "deobfuscate_dex_bytes", boom)
    recs, stats = _run_dex_string_deobf(b"dex\n035\x00", "classes.dex", DeobfBudget())
    assert recs == ()
    assert stats["budget_exhausted"] is True
    assert stats["coverage_gaps"] == {"dex": {"internal_error": 1}}
    raw, _ = _dex([("m", 2, _SECRET)])
    frozen_clock(monkeypatch)
    _ok_recs, ok_stats = deobfuscate_dex_bytes(raw)
    acc = merge_deobf_stats(merge_deobf_stats({}, ok_stats), stats)
    _merged, report = _merge_deobf_records((), {"status": "complete"}, [], DecodeLimits(), stats=acc)
    assert report["deobf_budget_exhausted"] is True
    assert report["deobf_coverage_gaps"] == {"dex": {"internal_error": 1}}
    assert _counts(report, "deobf_") == (1, 1, 0, 0, 0)


def test_visibility_names_each_gap_and_keeps_the_deobf_advice() -> None:
    decoded = {
        "status": "complete", "deobf_budget_exhausted": True, "deobf_largest_skipped_code_units": 70000,
        "deobf_coverage_gaps": {"methods": {"wall_clock": 3, "code_units_over_limit": 2}},
    }
    vis, why = V._dex_visibility({"dex_available": True, "dex_decode_visibility": decoded})
    assert vis == V.VIS_PARTIAL
    assert why == [
        "DEX 静态字节码反混淆预算触发（部分方法未完成扫描）；原始字符串池与已还原证据保留，见 dex_decode_visibility",
        "DEX 静态反混淆覆盖缺口：超出单方法代码单元上限未扫描 2 个方法（最长 70000 代码单元）；墙钟预算截断 3 个方法",
    ]
    actions = V.assess({"meta": {"dex_available": True, "dex_decode_visibility": decoded}})["next_actions"]
    assert any("DeobfBudget，原始字符串池已完整读取" in a for a in actions)
    assert all("DEX 字符串被截断" not in a for a in actions)


def test_long_method_gap_reaches_the_final_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    raw1, _ = _dex([("pad66000", None, ""), ("m", 64, _SECRET)], cls="Lcom/example/obf/One;")
    raw2, _ = _dex([("pad70000", None, ""), ("m", 2, "https://two.example.test/x")], cls="Lcom/example/obf/Two;")
    apk_path = tmp_path / "long_method.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", _minimal_axml("com.example.synthetic.longmethod"))
        zf.writestr("classes.dex", raw1)
        zf.writestr("classes2.dex", raw2)
    frozen_clock(monkeypatch)
    cfg = AnalysisConfig(online=False)
    ctx = load_apk(str(apk_path), cfg)
    try:
        strings = set(ctx.dex_strings())
        decoded = dict(ctx.dex_decode_report)
        report = run_pipeline(build_snapshot(ctx), cfg)
    finally:
        ctx.release_heavy_state()
    assert {_SECRET, "https://two.example.test/x"} <= strings
    assert decoded["deobf_recovered_count"] == 66
    assert decoded["deobf_coverage_gaps"] == {"methods": {"code_units_over_limit": 2}}
    assert _counts(decoded, "deobf_") == (4, 2, 2, 0, 0)
    assert decoded["deobf_largest_skipped_code_units"] == 70000
    assert decoded["deobf_budget_exhausted"] is True
    assert report.meta["dex_decode_visibility"]["deobf_coverage_gaps"] == decoded["deobf_coverage_gaps"]
    dex_src = report.meta["visibility"]["sources"]["dex"]
    assert dex_src["visibility"] == V.VIS_PARTIAL
    assert (
        "DEX 静态反混淆覆盖缺口：超出单方法代码单元上限未扫描 2 个方法（最长 70000 代码单元）；"
        "方法尝试 4、完成 2、跳过 2、中途中断 0、未到达 0"
    ) in dex_src["why"]


def test_deadline_inside_pass1_clinit_is_interrupted_not_completed(monkeypatch: pytest.MonkeyPatch) -> None:
    b = _MiniDexBuilder()
    b.add_type("[B")
    cls1, cls2 = "Lcom/example/obf/Init;", "Lcom/example/obf/Later;"
    spec1 = _ClassSpec(desc=cls1, methods=[
        _MethodSpec(cls1, "<clinit>", (), "V", 0x10008, 8, 0, 0),
        _MethodSpec(cls1, "a", (), "V", 0x0009, 8, 0, 0),
        _MethodSpec(cls1, "b", (), "V", 0x0009, 8, 0, 0),
    ])
    spec2 = _ClassSpec(desc=cls2, methods=[_MethodSpec(cls2, "c", (), "V", 0x0009, 8, 0, 0)])
    b.add_class(spec1)
    b.add_class(spec2)
    _s, t_idx, _p, _f, _m = b.finalize_indices()
    for spec in (*spec1.methods, *spec2.methods):
        spec.words = _loop_words(t_idx["[B"], 2)
    raw = b.build()
    clock = {"t": 1000.0}
    entered: list[object] = []
    real_cfg_info = dex_string_deobf._cfg_info

    def cfg_then_expire(words: tuple[int, ...], dl: float) -> object:
        clock["t"] = 2000.0
        entered.append(out := real_cfg_info(words, dl))
        return out

    monkeypatch.setattr(dex_string_deobf, "_now", lambda: clock["t"])
    monkeypatch.setattr(dex_string_deobf, "_cfg_info", cfg_then_expire)
    recs, stats = deobfuscate_dex_bytes(raw)
    assert entered == [None]
    assert recs == ()
    assert _gaps(stats) == {"methods": {"wall_clock": 3}, "classes": {"wall_clock": 1}, "budget": {"wall_clock": 1}}
    assert _counts(stats) == (1, 0, 0, 1, 0)


def test_deadline_inside_helper_classification_is_interrupted(monkeypatch: pytest.MonkeyPatch) -> None:
    b = _MiniDexBuilder()
    cls = "Lcom/example/obf/Helper;"
    spec = _ClassSpec(desc=cls, methods=[
        _MethodSpec(cls, "dec", ("[B",), "Ljava/lang/String;", 0x0009, 2, 1, 0),
        _MethodSpec(cls, "z", (), "V", 0x0009, 8, 0, 0),
    ])
    b.add_class(spec)
    _s, t_idx, _p, _f, _m = b.finalize_indices()
    spec.methods[0].words = [0x0000] * 300 + [0x0011]
    spec.methods[1].words = _loop_words(t_idx["[B"], 1)
    raw = b.build()
    clock = {"t": 1000.0}
    real_classify = dex_string_deobf._classify_helper

    def classify_then_expire(*args: Any, **kwargs: Any) -> Any:
        clock["t"] = 2000.0
        return real_classify(*args, **kwargs)

    monkeypatch.setattr(dex_string_deobf, "_now", lambda: clock["t"])
    monkeypatch.setattr(dex_string_deobf, "_classify_helper", classify_then_expire)
    recs, stats = deobfuscate_dex_bytes(raw)
    assert recs == ()
    assert _gaps(stats) == {"methods": {"wall_clock": 2}, "budget": {"wall_clock": 1}}
    assert _counts(stats) == (1, 0, 0, 1, 0)


def test_recovered_cap_leaves_later_methods_not_reached(monkeypatch: pytest.MonkeyPatch) -> None:
    second = "https://second.example.test/b"
    raw, _ = _dex([("a1", 3, _SECRET), ("b2", 3, second)])
    frozen_clock(monkeypatch)
    recs, stats = deobfuscate_dex_bytes(raw, budget=DeobfBudget(max_recovered=1))
    assert [r.value for r in recs] == [_SECRET]
    assert _gaps(stats) == {"methods": {"recovered_cap": 2}}
    assert _counts(stats) == (2, 1, 0, 0, 1)


def test_unreadable_code_item_is_skipped_and_the_rest_still_completes(monkeypatch: pytest.MonkeyPatch) -> None:
    second = "https://second.example.test/b"
    raw, _ = _dex([("a1", 2, _SECRET), ("b2", 2, second)])
    view = dex_string_deobf._DexView.open(raw)
    assert view is not None
    cd_off = struct.unpack_from("<8I", view.data, view.hdr[11])[6]
    parsed = dex_string_deobf._class_data(view, cd_off, 16, float("inf"))
    assert parsed is not None
    patched = bytearray(raw)
    struct.pack_into("<I", patched, parsed[1][0][1] + 12, 0x7FFFFFF0)
    frozen_clock(monkeypatch)
    recs, stats = deobfuscate_dex_bytes(bytes(patched))
    assert {r.value for r in recs} == {second}
    assert _gaps(stats) == {"methods": {"code_unreadable": 1}}
    assert _counts(stats) == (2, 1, 1, 0, 0)


_MULTI_GAP_DETAIL = (
    "DEX 静态反混淆覆盖缺口：墙钟预算截断 1 次 DEX 调用；超出单方法代码单元上限未扫描 1 个方法（最长 70000 代码单元）；"
    "单方法内联候选超过 64 组截断 1 个方法；墙钟预算截断 2 个方法；方法尝试 4、完成 1、跳过 1、中途中断 1、未到达 1"
)
_MULTI_GAP_DECODED: dict[str, Any] = {
    "status": "complete", "deobf_budget_exhausted": True, "deobf_largest_skipped_code_units": 70000,
    "deobf_coverage_gaps": {
        "methods": {"code_units_over_limit": 1, "wall_clock": 2, "inline_candidate_cap": 1}, "budget": {"wall_clock": 1},
    },
    "deobf_methods_attempted": 4, "deobf_methods_completed": 1, "deobf_methods_skipped": 1,
    "deobf_methods_interrupted": 1, "deobf_methods_not_reached": 1,
}
_TRUNCATED_WHY = "DEX 字符串数超上限被截断，后段未扫（分析器成功但未扫全）（admin_panel）"
_MAIN_PARTIAL_WHY = "主 DEX 部分失败、枚举中断或重复成员名无法唯一解析；见 main_dex_visibility"
_DEOBF_ACTION = "DEX 静态字节码反混淆触发预算上限（DeobfBudget，原始字符串池已完整读取）"
_TRUNC_ACTION = "DEX 字符串被截断：调高扫描上限或分片重跑，确认截断段内无遗漏端点"


def test_visibility_keeps_priority_and_lists_every_dex_gap_once() -> None:
    meta = {
        "dex_available": True, "dex_decode_visibility": _MULTI_GAP_DECODED,
        "dex_strings_truncated": True, "dex_strings_truncated_by": ["admin_panel"],
        "main_dex_visibility": {"complete": False},
    }
    vis, why = V._dex_visibility(meta)
    assert vis == V.VIS_PARTIAL
    assert why == [_MAIN_PARTIAL_WHY, _TRUNCATED_WHY, V._DEX_DEOBF_PARTIAL_REASON, _MULTI_GAP_DETAIL]
    actions = V.assess({"meta": meta})["next_actions"]
    assert sum(a.startswith(_DEOBF_ACTION) for a in actions) == 1
    assert actions.count(_TRUNC_ACTION) == 1


def test_stricter_dex_status_is_not_downgraded_by_extra_gaps() -> None:
    meta = {
        "dex_available": True, "is_hardened": True, "packed": "SyntheticPacker", "dex_decode_visibility": _MULTI_GAP_DECODED,
        "dex_strings_truncated": True, "dex_strings_truncated_by": ["admin_panel"],
    }
    vis, why = V._dex_visibility(meta)
    assert vis == V.VIS_STUB_ONLY
    assert why == [
        "加固判定 is_hardened=True（厂商：SyntheticPacker）", _TRUNCATED_WHY, V._DEX_DEOBF_PARTIAL_REASON, _MULTI_GAP_DETAIL,
    ]
    assert V.assess({"meta": meta})["sources"]["dex"]["visibility"] == V.VIS_STUB_ONLY


def test_simultaneous_gaps_reach_structured_report_and_html(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    two, three = "https://two.example.test/x", "https://three.example.test/c"
    raw1, _ = _dex([("pad70000", None, ""), ("m", 65, _SECRET)], cls="Lcom/example/obf/One;")
    raw2, _ = _dex([("a1", 3, two), ("b2", 3, three)], cls="Lcom/example/obf/Two;")
    apk_path = tmp_path / "multi_gap.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", _minimal_axml("com.example.synthetic.multigap"))
        zf.writestr("classes.dex", raw1)
        zf.writestr("classes2.dex", raw2)
    clock = {"t": 1000.0}
    real_cxor = dex_string_deobf._cxor

    def cxor_expire_after_two(data: bytes | bytearray, key: bytes, cap: int) -> bytes:
        out = real_cxor(data, key, cap)
        if out == two.encode("utf-8"):
            clock["t"] = 2000.0
        return out

    monkeypatch.setattr(dex_string_deobf, "_now", lambda: clock["t"])
    monkeypatch.setattr(dex_string_deobf, "_cxor", cxor_expire_after_two)
    monkeypatch.setattr(admin_panel, "_MAX_DEX_STRINGS", 1)
    monkeypatch.setenv("FXAPK_NO_PARALLEL", "1")
    cfg = AnalysisConfig(online=False)
    ctx = load_apk(str(apk_path), cfg)
    try:
        strings = set(ctx.dex_strings())
        decoded = dict(ctx.dex_decode_report)
        report = run_pipeline(build_snapshot(ctx), cfg)
    finally:
        ctx.release_heavy_state()
    assert {_SECRET, two} <= strings
    assert three not in strings
    assert decoded["deobf_coverage_gaps"] == _MULTI_GAP_DECODED["deobf_coverage_gaps"]
    assert _counts(decoded, "deobf_") == (4, 1, 1, 1, 1)
    assert decoded["deobf_recovered_count"] == 65
    assert report.meta["dex_strings_truncated"] is True
    dex_src = report.meta["visibility"]["sources"]["dex"]
    assert dex_src["visibility"] == V.VIS_PARTIAL
    why = dex_src["why"]
    assert len(why) == len(set(why))
    assert why.index(_TRUNCATED_WHY) < why.index(V._DEX_DEOBF_PARTIAL_REASON) < why.index(_MULTI_GAP_DETAIL)
    actions = report.meta["visibility"]["next_actions"]
    assert sum(a.startswith(_DEOBF_ACTION) for a in actions) == 1
    assert actions.count(_TRUNC_ACTION) == 1
    html = render_to_string(report)
    for text in (_TRUNCATED_WHY, V._DEX_DEOBF_PARTIAL_REASON, _MULTI_GAP_DETAIL):
        assert text in html
